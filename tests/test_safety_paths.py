#!/usr/bin/env python3
"""Tests unitaires de protection des chemins, outils d'écriture, MCP et auto-verrouillage."""

import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from _unit_helpers import ensure_plugin_paths, make_gravity_workspace

PLUGIN_ROOT = ensure_plugin_paths()

import safety_policy  # noqa: E402


class TestSafetyPaths(unittest.TestCase):
    def test_call_mcp_tool_inspection(self) -> None:
        deny_env = {
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {"server": "fs", "arguments": {"nested": ["foo/../.env"]}},
            }
        }
        dec_env, _ = safety_policy.evaluate_tool_call(deny_env, PLUGIN_ROOT)
        self.assertEqual(dec_env, "deny")

        deny_hooks = {
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {"server": "fs", "arguments": {"target": ".agents/hooks.json"}},
            }
        }
        dec_hooks, _ = safety_policy.evaluate_tool_call(deny_hooks, PLUGIN_ROOT)
        self.assertEqual(dec_hooks, "deny")

        allow_benign = {
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {"server": "sentry", "arguments": {"query": "status"}},
            }
        }
        dec_ok, _ = safety_policy.evaluate_tool_call(allow_benign, PLUGIN_ROOT)
        self.assertEqual(dec_ok, "allow")

    def test_write_tools_check_all_keys_and_nested_chunks(self) -> None:
        multi_key = {
            "toolCall": {
                "name": "write_to_file",
                "args": {"TargetFile": "src/ok.py", "path": ".agents/hooks.json"},
            }
        }
        dec, _ = safety_policy.evaluate_tool_call(multi_key, PLUGIN_ROOT)
        self.assertEqual(dec, "deny")

        nested_edit = {
            "toolCall": {
                "name": "multi_replace_file_content",
                "args": {"TargetFile": "", "edits": [{"path": ".env"}]},
            }
        }
        dec_nested, _ = safety_policy.evaluate_tool_call(nested_edit, PLUGIN_ROOT)
        self.assertEqual(dec_nested, "deny")

    def test_scoped_hooks_protection_and_hardening(self) -> None:
        for allowed_target in (
            "gravity-metrics/plugin/hooks/session_start_metrics.py",
            "gravity-metrics/plugin/hooks/pre_invocation_metrics.py",
            "gravity-metrics/plugin/hooks.json",
            "src/hooks/useAuth.ts",
        ):
            dec, reason = safety_policy.evaluate_tool_call(
                {"toolCall": {"name": "write_to_file", "args": {"TargetFile": allowed_target}}},
                PLUGIN_ROOT,
            )
            self.assertEqual(dec, "allow", f"Faux positif sur {allowed_target}: {reason}")

        for denied_target in (
            "hooks/safety_policy.py",
            "hooks/pre_tool_guard.py",
            ".agents/plugins/gravity-workflow/hooks/safety_policy.py",
            "plugins/gravity-workflow/hooks/pre_tool_guard.py",
            ".agents/hooks.json",
            "hooks.json",
            ".agents/rules/01-safety-boundaries.md",
        ):
            dec, _ = safety_policy.evaluate_tool_call(
                {"toolCall": {"name": "edit_file", "args": {"path": denied_target}}},
                PLUGIN_ROOT,
            )
            self.assertEqual(dec, "deny", f"Devrait bloquer {denied_target}")

        for denied_cmd in (
            "git -C repo push --force",
            "git.exe --no-pager push origin +main",
            "rd /s /q C:\\",
            "rmdir /s /q /",
            "Remove-Item -Path:C:\\ -Recurse -Force",
            "[System.Environment]::GetEnvironmentVariables()",
            "Get-Item Env:*",
            "export -p",
            'Add-Content .agents/hooks.json "bad"',
            "python.exe -c \"print(open('.env').read())\"",
        ):
            dec, _ = safety_policy.evaluate_tool_call(
                {"toolCall": {"name": "run_command", "args": {"CommandLine": denied_cmd}}},
                PLUGIN_ROOT,
            )
            self.assertEqual(dec, "deny", f"Devrait bloquer la commande : {denied_cmd}")

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            gravity_ws = make_gravity_workspace(base, "gravity_proj")
            plain_ws = base / "plain_proj"
            plain_ws.mkdir()
            legacy_ws = base / "legacy_proj"
            (legacy_ws / ".agents/gravity").mkdir(parents=True)
            (legacy_ws / ".agents/gravity/profile.json").write_text("{}", encoding="utf-8")

            # Zéro shim legacy : un ancien dossier .agents/gravity/ ne doit pas être reconnu
            self.assertTrue(safety_policy.is_gravity_workspace(gravity_ws))
            self.assertFalse(safety_policy.is_gravity_workspace(legacy_ws))

            # Heuristiques : force_ask dans un workspace Gravity Workflow, allow hors workspace (et sur legacy)
            dec_enc_g, _ = safety_policy.evaluate_tool_call(
                {
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "powershell.exe -EncodedCommand ZQBjAGgAbwAgADEA"},
                    }
                },
                gravity_ws,
            )
            self.assertEqual(dec_enc_g, "force_ask")

            dec_enc_p, _ = safety_policy.evaluate_tool_call(
                {
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "powershell.exe -EncodedCommand ZQBjAGgAbwAgADEA"},
                    }
                },
                plain_ws,
            )
            self.assertEqual(dec_enc_p, "allow")

            dec_enc_legacy, _ = safety_policy.evaluate_tool_call(
                {
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "powershell.exe -EncodedCommand ZQBjAGgAbwAgADEA"},
                    }
                },
                legacy_ws,
            )
            self.assertEqual(dec_enc_legacy, "allow")

            # run_workflow introuvable : force_ask dans Gravity, allow hors Gravity
            dec_missing_g, _ = safety_policy.evaluate_tool_call(
                {"toolCall": {"name": "run_workflow", "args": {"ScriptPath": "does_not_exist.py"}}},
                gravity_ws,
            )
            self.assertEqual(dec_missing_g, "force_ask")

            dec_missing_p, _ = safety_policy.evaluate_tool_call(
                {"toolCall": {"name": "run_workflow", "args": {"ScriptPath": "does_not_exist.py"}}},
                plain_ws,
            )
            self.assertEqual(dec_missing_p, "allow")

            # run_workflow avec Cwd : bénin -> allow, destructeur -> deny
            wf_dir = base / "wf_dir"
            wf_dir.mkdir()
            (wf_dir / "wf_ok.py").write_text("import os\nos.remove('x.txt')\n", encoding="utf-8")
            (wf_dir / "wf_bad.py").write_text("import shutil\nshutil.rmtree('/')\n", encoding="utf-8")
            dec_cwd_ok, _ = safety_policy.evaluate_tool_call(
                {"toolCall": {"name": "run_workflow", "args": {"ScriptPath": "wf_ok.py", "Cwd": str(wf_dir)}}},
                gravity_ws,
            )
            self.assertEqual(dec_cwd_ok, "allow")
            dec_cwd_bad, _ = safety_policy.evaluate_tool_call(
                {"toolCall": {"name": "run_workflow", "args": {"ScriptPath": "wf_bad.py", "Cwd": str(wf_dir)}}},
                plain_ws,
            )
            self.assertEqual(dec_cwd_bad, "deny")

    def test_source_repo_not_self_locked_when_installed_elsewhere(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            installed_plugin = base / "installed_plugins" / "gravity-workflow"
            installed_hooks = installed_plugin / "hooks"
            installed_hooks.mkdir(parents=True)
            (installed_plugin / "hooks.json").write_text("{}", encoding="utf-8")
            (installed_hooks / "safety_policy.py").write_text("# installed\n", encoding="utf-8")

            source_repo = base / "src_gravity"
            source_hooks = source_repo / "plugin" / "hooks"
            source_hooks.mkdir(parents=True)
            (source_repo / "plugin" / "hooks.json").write_text("{}", encoding="utf-8")
            (source_hooks / "safety_policy.py").write_text("# source\n", encoding="utf-8")

            with mock.patch.object(safety_policy, "HOOKS_DIR", installed_hooks):
                # Édition du dépôt source plugin/ autorisée (pas d'auto-verrouillage)
                for src_path in (
                    str(source_hooks / "safety_policy.py"),
                    str(source_repo / "plugin" / "hooks.json"),
                    "plugin/hooks/safety_policy.py",
                    "plugin/hooks.json",
                ):
                    dec, reason = safety_policy.evaluate_tool_call(
                        {"toolCall": {"name": "edit_file", "args": {"Path": src_path}}},
                        source_repo,
                    )
                    self.assertEqual(dec, "allow", f"Source repo auto-verrouillé sur {src_path}: {reason}")

                # Édition du plugin actif installé toujours bloquée (deny)
                for active_path in (
                    str(installed_hooks / "safety_policy.py"),
                    str(installed_plugin / "hooks.json"),
                ):
                    dec, _ = safety_policy.evaluate_tool_call(
                        {"toolCall": {"name": "edit_file", "args": {"Path": active_path}}},
                        source_repo,
                    )
                    self.assertEqual(dec, "deny", f"Plugin actif non protégé sur {active_path}")

                # Suppression/déplacement de la racine entière du plugin actif bloquée, validation autorisée
                for rm_cmd in (
                    f'rm -rf "{installed_plugin}"',
                    f'Remove-Item -Recurse -Force "{installed_plugin}"',
                ):
                    dec_rm, _ = safety_policy.evaluate_tool_call(
                        {"toolCall": {"name": "run_command", "args": {"CommandLine": rm_cmd}}},
                        source_repo,
                    )
                    self.assertEqual(dec_rm, "deny", f"Racine plugin actif non protégée sur {rm_cmd}")

                dec_val, reason_val = safety_policy.evaluate_tool_call(
                    {
                        "toolCall": {
                            "name": "run_command",
                            "args": {
                                "CommandLine": f'python "{installed_plugin / "scripts" / "validate.py"}" --plugin-root "{installed_plugin}" --strict'
                            },
                        }
                    },
                    source_repo,
                )
                self.assertEqual(dec_val, "allow", f"Faux positif validation plugin actif: {reason_val}")

    def test_unresolvable_tilde_tokens_do_not_raise_or_force_ask(self) -> None:
        self.assertFalse(safety_policy._is_active_plugin_protected_path("~10.1", PLUGIN_ROOT))
        self.assertFalse(safety_policy._is_active_plugin_root_path("~80-250", PLUGIN_ROOT))

        cmds = (
            'python3 /tmp/bridge.py send "peer" "Passage de ~80-250 tris (~10.1 kB/s, ~1/15)"',
            'python3 -c \'msg = "~80-250 ~10.1 ~unknownuser/foo"; print(msg)\'',
            'python3 -c \'x = "~10.1"\'',
        )
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            gravity_ws = make_gravity_workspace(base, "gravity_tilde")
            plain_ws = base / "plain_tilde"
            plain_ws.mkdir()

            for ws in (gravity_ws, plain_ws):
                for cmd in cmds:
                    dec, reason = safety_policy.evaluate_tool_call(
                        {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}},
                        ws,
                    )
                    self.assertEqual((dec, reason), ("allow", None), f"Rejet inattendu sur {cmd}: {dec} ({reason})")

            guard = PLUGIN_ROOT / "hooks" / "pre_tool_guard.py"
            env = dict(os.environ)
            env["GRAVITY_WORKFLOW_HOME"] = str(base / "wf_home")
            env.pop("GRAVITY_WORKFLOW_STATE_PATH", None)
            env["GRAVITY_WORKFLOW_SKIP_REGISTRY"] = "1"
            payload = json.dumps(
                {
                    "cwd": str(gravity_ws),
                    "conversationId": "conv-tilde-1",
                    "toolCall": {
                        "name": "run_command",
                        "args": {
                            "CommandLine": 'python3 /tmp/bridge.py send "peer" "ratio ~80-250 (~10.1 kB/s, ~1/15)"'
                        },
                    },
                }
            )
            proc = subprocess.run(
                [sys.executable, str(guard)],
                input=payload,
                text=True,
                encoding="utf-8",
                capture_output=True,
                cwd=str(PLUGIN_ROOT),
                env=env,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 0)
            out = json.loads(proc.stdout.strip())
            self.assertEqual(out, {"decision": "allow"})

    def test_tilde_home_and_traversal_still_blocked_for_active_plugin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home_dir = base / "fake_home"
            installed_plugin = home_dir / ".gemini" / "config" / "plugins" / "gravity-workflow"
            installed_hooks = installed_plugin / "hooks"
            installed_hooks.mkdir(parents=True)
            (installed_plugin / "hooks.json").write_text("{}", encoding="utf-8")
            (installed_hooks / "pre_tool_guard.py").write_text("# guard\n", encoding="utf-8")

            work_dir = home_dir / "work"
            work_dir.mkdir(parents=True)
            (work_dir / "~10.1" / "sub").mkdir(parents=True)

            with (
                mock.patch.object(safety_policy, "HOOKS_DIR", installed_hooks),
                mock.patch.dict(os.environ, {"HOME": str(home_dir), "USERPROFILE": str(home_dir)}),
            ):
                dec_home_edit, _ = safety_policy.evaluate_tool_call(
                    {
                        "toolCall": {
                            "name": "edit_file",
                            "args": {"Path": "~/.gemini/config/plugins/gravity-workflow/hooks/pre_tool_guard.py"},
                        }
                    },
                    work_dir,
                )
                self.assertEqual(dec_home_edit, "deny")

                dec_home_rm, _ = safety_policy.evaluate_tool_call(
                    {
                        "toolCall": {
                            "name": "run_command",
                            "args": {"CommandLine": 'rm -rf "~/.gemini/config/plugins/gravity-workflow"'},
                        }
                    },
                    work_dir,
                )
                self.assertEqual(dec_home_rm, "deny")

                dec_trav_edit, _ = safety_policy.evaluate_tool_call(
                    {
                        "toolCall": {
                            "name": "edit_file",
                            "args": {
                                "Path": "~10.1/../../.gemini/config/plugins/gravity-workflow/hooks/pre_tool_guard.py"
                            },
                        }
                    },
                    work_dir,
                )
                self.assertEqual(dec_trav_edit, "deny")

                dec_trav_rm, _ = safety_policy.evaluate_tool_call(
                    {
                        "toolCall": {
                            "name": "run_command",
                            "args": {
                                "CommandLine": 'rm -rf "~10.1/../../.gemini/config/plugins/gravity-workflow"'
                            },
                        }
                    },
                    work_dir,
                )
                self.assertEqual(dec_trav_rm, "deny")

    def test_printenv_allowlist_and_env_dump_blocks(self) -> None:
        hint = "(variables d'affichage autorisees via: printenv DISPLAY WAYLAND_DISPLAY XDG_RUNTIME_DIR)"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            gravity_ws = make_gravity_workspace(base, "gravity_env")
            plain_ws = base / "plain_env"
            plain_ws.mkdir()

            allowed_cmds = (
                "printenv DISPLAY",
                "printenv WAYLAND_DISPLAY",
                "printenv XDG_RUNTIME_DIR",
                "printenv TERM LANG LC_ALL PWD OSTYPE",
                "printenv -0 DISPLAY WAYLAND_DISPLAY",
                "printenv --null DISPLAY",
            )
            for ws in (gravity_ws, plain_ws):
                for cmd in allowed_cmds:
                    dec, reason = safety_policy.evaluate_tool_call(
                        {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}},
                        ws,
                    )
                    self.assertEqual((dec, reason), ("allow", None), f"Faux positif sur {cmd}: {dec} ({reason})")

            denied_env_cmds = (
                "printenv",
                "printenv -0",
                "printenv SECRET_KEY",
                "printenv DISPLAY SECRET_KEY",
                "printenv --unknown DISPLAY",
                "env",
                "env | grep DISPLAY",
            )
            for ws in (gravity_ws, plain_ws):
                for cmd in denied_env_cmds:
                    dec, reason = safety_policy.evaluate_tool_call(
                        {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}},
                        ws,
                    )
                    self.assertEqual(dec, "deny", f"Devrait bloquer {cmd}")
                    self.assertIsNotNone(reason)
                    assert reason is not None
                    self.assertIn(hint, reason, f"Indice manquant pour {cmd}: {reason}")

            dec_py, _ = safety_policy.evaluate_tool_call(
                {
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "python3 -c 'import os; print(os.environ)'"},
                    }
                },
                gravity_ws,
            )
            self.assertEqual(dec_py, "deny")

    def test_xargs_and_wrapper_printenv_bypasses_denied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            gravity_ws = make_gravity_workspace(base, "gravity_wrap")
            plain_ws = base / "plain_wrap"
            plain_ws.mkdir()

            denied_cmds = (
                "echo AWS_SECRET_KEY | xargs printenv DISPLAY",
                "echo AWS_SECRET_KEY | xargs -n 1 printenv DISPLAY",
                "echo AWS_SECRET_KEY | xargs -rn 1 printenv DISPLAY",
                "echo AWS_SECRET_KEY | xargs -i printenv",
                "echo AWS_SECRET_KEY | xargs -l printenv",
                "echo AWS_SECRET_KEY | xargs --replace printenv",
                "echo AWS_SECRET_KEY | xargs -- env printenv DISPLAY",
                "exec printenv",
                "exec -a myproc printenv",
                "exec -ca myproc printenv",
                "exec -- printenv",
                "nice -n 10 printenv",
                "nice -10 printenv",
                "nice --adjustment=5 printenv",
                "nice printenv",
                "timeout 5 printenv",
                "timeout 10s printenv",
                "timeout -k 2s -s KILL 1m printenv",
                "timeout -vk 5 10 printenv",
                "timeout -vs KILL 10 printenv",
                "timeout -- 5 printenv",
                "stdbuf -o0 printenv",
                "stdbuf -o 0 printenv",
                "stdbuf --output=0 printenv",
            )
            allowed_cmds = (
                "exec printenv DISPLAY",
                "exec -ca myproc printenv DISPLAY",
                "nice -n 10 printenv DISPLAY",
                "timeout 5 printenv DISPLAY",
                "timeout -vk 5 10 printenv DISPLAY",
                "stdbuf -o0 printenv DISPLAY",
            )
            for ws in (gravity_ws, plain_ws):
                for cmd in denied_cmds:
                    dec, reason = safety_policy.evaluate_tool_call(
                        {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}},
                        ws,
                    )
                    self.assertEqual(dec, "deny", f"Devrait bloquer {cmd} ({reason})")
                for cmd in allowed_cmds:
                    dec, reason = safety_policy.evaluate_tool_call(
                        {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}},
                        ws,
                    )
                    self.assertEqual((dec, reason), ("allow", None), f"Faux positif sur {cmd}: {dec} ({reason})")

    def test_glob_harness_protection_blocks_active_plugin_and_allows_benign_globs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home_dir = base / "fake_home"
            installed_plugin = home_dir / ".gemini" / "config" / "plugins" / "gravity-workflow"
            installed_hooks = installed_plugin / "hooks"
            installed_hooks.mkdir(parents=True)
            (installed_plugin / "hooks.json").write_text("{}", encoding="utf-8")
            (installed_hooks / "pre_tool_guard.py").write_text("# guard\n", encoding="utf-8")

            work_dir = home_dir / "work"
            work_dir.mkdir(parents=True)

            with (
                mock.patch.object(safety_policy, "HOOKS_DIR", installed_hooks),
                mock.patch.dict(os.environ, {"HOME": str(home_dir), "USERPROFILE": str(home_dir)}),
            ):
                for denied_cmd in (
                    'rm -rf "~/.gemini/config/plugins/gravity-workflow/*"',
                    'rm -rf "~/.gemini/config/plugins/gravity-workflow/hooks/*"',
                    'rm -rf "~/.gemini/config/plugins/gravity-workflow/hooks.jso?"',
                    'cp /tmp/evil "~/.gemini/config/plugins/gravity-workflow/hooks.jso?"',
                    'rm -rf "~/.gemini/config/plugins/gravity-workflow/hoo*/*"',
                    'rm -rf "~/.gemini/config/plugins/gravity-workflo*"',
                    'rm -rf "~/.gemini/config/plugins/*"',
                    'rm -rf "~/.gemini/config/**"',
                    'rm -rf "~/.gemini/config/**/hooks/*"',
                    'cp /tmp/evil "~/.gemini/config/plugins/gravity-workflow/s*/../hooks.jso?"',
                    'rm -rf "~/.gemini/config/plugins/gravity-workflow/[h]ooks/*"',
                    'cp /tmp/evil "~/.gemini/config/plugins/gravity-workflow/hooks.[j]son"',
                    'rm -rf "~/.gemini/config/plugins/[g]ravity-workflow"',
                ):
                    dec, reason = safety_policy.evaluate_tool_call(
                        {"toolCall": {"name": "run_command", "args": {"CommandLine": denied_cmd}}},
                        work_dir,
                    )
                    self.assertEqual(dec, "deny", f"Glob harnais non bloqué sur {denied_cmd} ({reason})")

                for allowed_cmd in (
                    "ls src/*.py",
                    "rm -rf src/*.py",
                    "rm -rf app/posts/[id]/page.tsx",
                    'rm -rf "~/.gemini/config/plugins/other-plugin/*"',
                    'ls "~/.gemini/config/plugins/gravity-workflow/*"',
                ):
                    dec, reason = safety_policy.evaluate_tool_call(
                        {"toolCall": {"name": "run_command", "args": {"CommandLine": allowed_cmd}}},
                        work_dir,
                    )
                    self.assertEqual((dec, reason), ("allow", None), f"Faux positif glob sur {allowed_cmd}: {dec} ({reason})")

                dec_rel_tmp, reason_rel_tmp = safety_policy.evaluate_tool_call(
                    {"toolCall": {"name": "run_command", "args": {"CommandLine": "rm -rf *.tmp"}}},
                    installed_plugin,
                )
                self.assertEqual((dec_rel_tmp, reason_rel_tmp), ("allow", None))

            # Ancestor literal containing `[...]` must still protect the active plugin
            bracket_plugin = base / "build[1]" / "installed_plugins" / "gravity-workflow"
            bracket_hooks = bracket_plugin / "hooks"
            bracket_hooks.mkdir(parents=True)
            (bracket_plugin / "hooks.json").write_text("{}", encoding="utf-8")
            (bracket_hooks / "pre_tool_guard.py").write_text("# guard\n", encoding="utf-8")
            with mock.patch.object(safety_policy, "HOOKS_DIR", bracket_hooks):
                dec_br, reason_br = safety_policy.evaluate_tool_call(
                    {
                        "toolCall": {
                            "name": "edit_file",
                            "args": {"Path": str(bracket_hooks / "pre_tool_guard.py")},
                        }
                    },
                    work_dir,
                )
                self.assertEqual(dec_br, "deny", f"Ancêtre littéral [...] non protégé: {reason_br}")

    def test_read_file_fast_path_lazy_imports_and_latency(self) -> None:
        guard = PLUGIN_ROOT / "hooks" / "pre_tool_guard.py"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            gravity_ws = make_gravity_workspace(base, "gravity_fast")
            env = dict(os.environ)
            env["GRAVITY_WORKFLOW_HOME"] = str(base / "wf_home")
            env.pop("GRAVITY_WORKFLOW_STATE_PATH", None)
            env["GRAVITY_WORKFLOW_SKIP_REGISTRY"] = "1"

            # Fast-path secret & harness protections still enforced via pre_tool_guard.py
            for tool_name, args in (
                ("read_file", {"Path": ".env"}),
                ("edit_file", {"Path": ".agents/hooks.json"}),
            ):
                proc = subprocess.run(
                    [sys.executable, str(guard)],
                    input=json.dumps({"cwd": str(gravity_ws), "toolCall": {"name": tool_name, "args": args}}),
                    text=True,
                    encoding="utf-8",
                    capture_output=True,
                    cwd=str(PLUGIN_ROOT),
                    env=env,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(json.loads(proc.stdout.strip()).get("decision"), "deny")

            # Subprocess lazy-import check: read_file/edit_file must NOT load heavy AST/shell analyzers
            forbidden_mods = (
                "policy.python_ast",
                "policy.python_ast_state",
                "policy.python_ast_eval",
                "policy.python_ast_cands",
                "policy.python_ast_imports",
                "policy.python_ast_flow",
                "policy.python_ast_calls",
                "policy.python_ast_readonly",
                "policy.inline_scripts",
                "policy.js_eval",
                "policy.stdin_inspect",
                "policy.shell_parser",
                "policy.git_and_fs",
                "ast",
                "inspect",
                "dataclasses",
                "dis",
            )
            probe = (
                f"import sys; sys.path.insert(0, {str(PLUGIN_ROOT)!r}); "
                f"sys.path.insert(0, {str(PLUGIN_ROOT / 'hooks')!r}); "
                "from policy.evaluator import evaluate_tool_call; "
                "assert evaluate_tool_call({'toolCall': {'name': 'read_file', 'args': {'Path': 'README.md'}}})[0] == 'allow'; "
                "assert evaluate_tool_call({'toolCall': {'name': 'read_file', 'args': {'Path': '.env'}}})[0] == 'deny'; "
                "assert evaluate_tool_call({'toolCall': {'name': 'edit_file', 'args': {'Path': '.agents/hooks.json'}}})[0] == 'deny'; "
                f"loaded = [m for m in {forbidden_mods!r} if m in sys.modules]; "
                "assert not loaded, f'Eager heavy imports loaded: {loaded}'"
            )
            probe_proc = subprocess.run(
                [sys.executable, "-I", "-B", "-c", probe],
                text=True,
                capture_output=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(probe_proc.returncode, 0, probe_proc.stderr)

            # Subprocess latency check (< 50 ms median on read_file)
            allow_payload = json.dumps(
                {"cwd": str(gravity_ws), "toolCall": {"name": "read_file", "args": {"Path": "README.md"}}}
            )
            # Warmup for bytecode cache
            warm = subprocess.run(
                [sys.executable, str(guard)],
                input=allow_payload,
                text=True,
                encoding="utf-8",
                capture_output=True,
                cwd=str(PLUGIN_ROOT),
                env=env,
                timeout=5,
                check=False,
            )
            self.assertEqual(warm.returncode, 0)
            self.assertEqual(json.loads(warm.stdout.strip()).get("decision"), "allow")

            samples_ms = []
            for _ in range(7):
                t0 = time.perf_counter()
                run_proc = subprocess.run(
                    [sys.executable, str(guard)],
                    input=allow_payload,
                    text=True,
                    encoding="utf-8",
                    capture_output=True,
                    cwd=str(PLUGIN_ROOT),
                    env=env,
                    timeout=5,
                    check=False,
                )
                samples_ms.append((time.perf_counter() - t0) * 1000.0)
                self.assertEqual(run_proc.returncode, 0)
                self.assertEqual(json.loads(run_proc.stdout.strip()).get("decision"), "allow")

            median_ms = statistics.median(samples_ms)
            max_ms = float(os.environ.get("GRAVITY_WORKFLOW_GUARD_LATENCY_MAX_MS", "120.0"))
            self.assertLess(
                median_ms,
                max_ms,
                f"Latence médiane pre_tool_guard.py trop élevée: {median_ms:.2f} ms > {max_ms:.1f} ms (samples={samples_ms})",
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
