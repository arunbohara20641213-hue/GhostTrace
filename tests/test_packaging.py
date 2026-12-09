from pathlib import Path


def test_ci_matrix_and_build_spec_exist():
    workspace = Path(__file__).resolve().parents[1]

    ci = (workspace / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    spec = (workspace / "build.spec").read_text(encoding="utf-8")

    assert "windows-latest" in ci
    assert "ubuntu-latest" in ci
    assert "macos-latest" in ci
    assert "pytest --cov=ghosttrace/core" in ci
    assert 'name="ghosttrace"' in spec


def test_pyinstaller_extra_declared():
    import tomllib

    workspace = Path(__file__).resolve().parents[1]
    project = tomllib.loads((workspace / "pyproject.toml").read_text(encoding="utf-8"))

    extras = project["project"]["optional-dependencies"]
    assert any("pyinstaller" in dependency.lower() for dependency in extras["packaging"])
