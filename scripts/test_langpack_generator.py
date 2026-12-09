import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class LangpackGeneratorTest(unittest.TestCase):
    def test_specs_can_be_loaded_by_filename(self):
        directory = Path(__file__).resolve().parent / "langpack"
        specs = ["specs_js_a11y.py", "specs_csharp1.py", "specs_python.py", "specs_java10.py"]
        code = "import runpy, sys; assert all(runpy.run_path(p)['RULES'] for p in sys.argv[1:])"
        with tempfile.TemporaryDirectory() as temp:
            result = subprocess.run(
                [sys.executable, "-I", "-c", code, *(directory / name for name in specs)],
                cwd=temp, capture_output=True, text=True,
            )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_specs_load_from_the_generator_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scripts = root / "scripts"
            shutil.copytree(Path(__file__).parent / "langpack", scripts / "langpack",
                            ignore=shutil.ignore_patterns("__pycache__"))
            (root / "internal/infrastructure/tools/sast").mkdir(parents=True)
            catalog = root / "internal/infrastructure/rulecatalog/testdata"
            catalog.mkdir(parents=True)
            (catalog / "rule_keys.txt").touch()
            env = os.environ.copy()
            env.pop("PYTHONPATH", None)
            env.pop("PYTHONSAFEPATH", None)
            for cwd, args in (
                (root, ["-I", "scripts/langpack/genrules.py"]),
                (root, ["-P", "scripts/langpack/genrules.py"]),
                (scripts, ["-m", "langpack.genrules"]),
            ):
                with self.subTest(args=args):
                    result = subprocess.run(
                        [sys.executable, *args], cwd=cwd, env=env,
                        capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
