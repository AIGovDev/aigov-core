from pathlib import Path


def test_aigov_cli_is_primary_and_govai_remains_compatible():
    pyproject = Path(__file__).parents[1] / "pyproject.toml"
    source = pyproject.read_text(encoding="utf-8")
    scripts_section = source.split("[project.scripts]", 1)[1].split("\n[", 1)[0]
    scripts = {
        line.split("=", 1)[0].strip(): line.split("=", 1)[1].strip().strip('"')
        for line in scripts_section.splitlines()
        if "=" in line and not line.lstrip().startswith("#")
    }

    assert scripts["aigov"] == "aigov_py.cli:main"
    assert scripts["govai"] == scripts["aigov"]
