"""The managed policy check, on files of its own: MAMIP's are GPL-licensed and stay out of the
repository."""

import json

import pytest

from managed_policy_check import Result, check_file, check_folder, main

READ = {"Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:Get*", "Resource": "*"}]}


def printed(document):
    """A file in MAMIP's shape: what `aws iam get-policy-version` prints."""
    return json.dumps({"PolicyVersion": {"Document": document, "VersionId": "v1",
                                         "IsDefaultVersion": True,
                                         "CreateDate": "2026-01-01T00:00:00+00:00"}}, indent=4)


@pytest.fixture
def mamip(tmp_path):
    """A MAMIP copy with one policy that loads and one empty file."""
    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "ReadOnly").write_text(printed(READ))
    (tmp_path / "policies" / "Empty").write_text("")
    return tmp_path


def write(mamip, name, text):
    path = mamip / "policies" / name
    path.write_text(text)
    return path


def test_a_policy_loads(mamip):
    assert check_file(mamip / "policies" / "ReadOnly") == Result("ReadOnly")


def test_a_variable_before_an_arns_fifth_colon_loads(mamip):
    decrypt = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "kms:Decrypt",
         "Resource": "arn:*:kms:*:${aws:PrincipalAccount}:key/*"}]}
    assert check_file(write(mamip, "Decrypt", printed(decrypt))) == Result("Decrypt")


def test_a_policy_the_loader_refuses(mamip):
    home = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "${aws:username}"}]}
    result = check_file(write(mamip, "Home", printed(home)))
    assert result.refusal == ("Home statement 0: 'Resource' entry '${aws:username}': policy "
                              "variables can only be used in an ARN")
    assert result.not_a_policy is None


def test_a_repeated_key_is_refused(mamip):
    # json.loads would keep only the last "Effect" and load this Deny as an Allow.
    text = printed(READ).replace('"Effect": "Allow"', '"Effect": "Deny", "Effect": "Allow"')
    assert check_file(write(mamip, "Twice", text)).refusal == "Twice: duplicate key 'Effect'"


@pytest.mark.parametrize("text, why", [
    ("", "the file is empty"),
    ("\n  \n", "the file is empty"),
    ("{", "not JSON"),
    ('{"Policy": {}}', "no PolicyVersion.Document object"),
    ('{"PolicyVersion": {"Document": "%7B%7D"}}', "no PolicyVersion.Document object"),
    ("[]", "no PolicyVersion.Document object"),
])
def test_files_that_arent_policies(mamip, text, why):
    result = check_file(write(mamip, "Other", text))
    assert result.not_a_policy.startswith(why)
    assert result.refusal is None


def test_a_link_a_folder_and_binary_data_arent_read(mamip):
    link = mamip / "policies" / "Link"
    link.symlink_to(mamip / "policies" / "ReadOnly")
    (mamip / "policies" / "Folder").mkdir()
    (mamip / "policies" / "Binary").write_bytes(b"\xff\xfe\x00")
    assert check_file(link).not_a_policy == "not a regular file, so it isn't read"
    assert check_file(mamip / "policies" / "Folder").not_a_policy.startswith("not a regular file")
    assert check_file(mamip / "policies" / "Binary").not_a_policy == "not UTF-8 text"


def test_every_file_is_checked_in_name_order(mamip):
    assert [result.name for result in check_folder(mamip)] == ["Empty", "ReadOnly"]


def test_the_output_when_every_policy_loads(mamip, capsys):
    assert main([str(mamip)]) == 0
    assert capsys.readouterr().out == (
        "Policies loaded: 1 of 1\n"
        "Policies refused: 0\n"
        "Files that aren't policies: 1\n"
        "  Empty: the file is empty\n"
    )


def test_the_output_when_a_policy_is_refused(mamip, capsys):
    write(mamip, "Unversioned", printed({"Statement": []}))
    assert main([str(mamip)]) == 1
    assert capsys.readouterr().out == (
        "Policies loaded: 1 of 2\n"
        "Policies refused: 1\n"
        "  Unversioned: 'Statement' must not be empty\n"
        "Files that aren't policies: 1\n"
        "  Empty: the file is empty\n"
    )


def test_a_folder_without_policies_is_an_error(tmp_path, capsys):
    assert main([str(tmp_path)]) == 2
    assert "policies isn't a folder" in capsys.readouterr().err
