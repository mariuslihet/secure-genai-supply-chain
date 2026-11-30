"""Validate manual release input and package metadata without shell interpolation."""
import argparse
import re
import tomllib
from pathlib import Path


def validate_tag(tag, project_file="pyproject.toml"):
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise ValueError("Release tags must use vMAJOR.MINOR.PATCH")
    version = tomllib.loads(Path(project_file).read_text(encoding="utf-8"))["project"]["version"]
    if tag[1:] != version:
        raise ValueError("Release tag and project version differ")
    return version


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("tag")
    print(validate_tag(parser.parse_args().tag))
