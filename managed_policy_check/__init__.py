"""Check the analyzer's loader against every AWS managed policy.

This is a dev tool, kept outside src/ like simulator_check/. It reads a local copy of MAMIP
(https://github.com/z0ph/MAMIP), a public repository with a file for every AWS managed policy in its
policies/ folder, and never calls AWS:

    git clone --depth 1 https://github.com/z0ph/MAMIP.git ~/MAMIP
    python -m managed_policy_check ~/MAMIP

Each file holds what `aws iam get-policy-version` prints for a policy's default version. The check
loads each policy document with the analyzer's loader, as an identity policy, and prints how many
loaded, every policy the loader refused with its reason, and every file that isn't a policy. It
exits with 0 when every policy loads, 1 when the loader refused one, and 2 when the folder has no
policies/ folder.

Loading a policy only shows that the analyzer accepts it, not that it evaluates the policy the way
AWS does: the simulator check covers that. See docs/managed-policy-check.md.

MAMIP is GPL-licensed, so none of its files are copied into this repository. The tests use policy
files of their own.
"""

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path

from iam_analyzer import _validation
from iam_analyzer.errors import PolicyError, PolicyParseError
from iam_analyzer.loader import parse_policy
from iam_analyzer.models import PolicyType

POLICIES = "policies"


@dataclass(frozen=True)
class Result:
    """What the loader made of one file: its policy loaded, or `refusal` is the loader's reason for
    refusing it, or `not_a_policy` says why the file isn't a policy."""

    name: str
    refusal: str | None = None
    not_a_policy: str | None = None


def check_folder(mamip: Path) -> list[Result]:
    """Load every file in the policies/ folder of the MAMIP copy at `mamip`, in name order.

    Raises FileNotFoundError when there is no such folder.
    """
    folder = mamip / POLICIES
    if not folder.is_dir():
        raise FileNotFoundError(f"{folder} isn't a folder: give the MAMIP copy, which has one")
    results = []
    for path in sorted(folder.iterdir()):
        try:
            results.append(check_file(path))
        except Exception as exc:  # a bug in the loader: say which file found it
            exc.add_note(f"while loading {path}")
            raise
    return results


def check_file(path: Path) -> Result:
    """Load the policy in one of MAMIP's files, named after the file as a policy file is."""
    name = path.name
    if path.is_symlink() or not path.is_file():
        return Result(name, not_a_policy="not a regular file, so it isn't read")
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return Result(name, not_a_policy="not UTF-8 text")
    except OSError as exc:
        return Result(name, not_a_policy=f"can't be read: {exc.strerror}")
    if not text.strip():
        return Result(name, not_a_policy="the file is empty")
    try:
        output = json.loads(text)
    except json.JSONDecodeError:
        return Result(name, not_a_policy="not JSON")
    version = output.get("PolicyVersion") if isinstance(output, dict) else None
    if not (isinstance(version, dict) and isinstance(version.get("Document"), dict)):
        return Result(name, not_a_policy="no PolicyVersion.Document object, where "
                                         "get-policy-version prints the policy")
    try:
        # Decoded again, because json.loads silently keeps the last copy of a repeated key.
        document = _validation.load_json(text, name, error=PolicyParseError)
        parse_policy(document["PolicyVersion"]["Document"], name=name, kind=PolicyType.IDENTITY)
    except PolicyError as exc:
        return Result(name, refusal=str(exc))
    return Result(name)


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        results = check_folder(Path(args.mamip).expanduser())
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    policies = [result for result in results if result.not_a_policy is None]
    refused = [result for result in policies if result.refusal is not None]
    others = [result for result in results if result.not_a_policy is not None]
    print(f"Policies loaded: {len(policies) - len(refused):,} of {len(policies):,}")
    print(f"Policies refused: {len(refused):,}")
    for result in refused:
        print(f"  {result.refusal}")  # the loader's reason starts with the policy's name
    print(f"Files that aren't policies: {len(others):,}")
    for result in others:
        print(f"  {result.name}: {result.not_a_policy}")
    return 1 if refused else 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m managed_policy_check",
        description="Load every AWS managed policy in a local copy of MAMIP with the analyzer's "
        "loader. Never calls AWS.",
    )
    parser.add_argument(
        "mamip", help=f"the MAMIP copy, such as ~/MAMIP, with its {POLICIES}/ folder"
    )
    return parser
