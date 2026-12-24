# Checking the analyzer against every AWS managed policy

Run on 2026-12-24. The analyzer's loader read every AWS managed policy in
[MAMIP](https://github.com/z0ph/MAMIP), a public repository that keeps a copy of each one, at commit
[`0154f9b`](https://github.com/z0ph/MAMIP/commit/0154f9b5a1b278ceaa068356e129389a9fe232b6), dated
2026-12-24. Thanks to MAMIP for keeping the copies up to date.
- **What's in MAMIP:** its `policies/` folder has a file for each AWS managed policy, holding what
  `aws iam get-policy-version` prints for the policy's default version.
- **The check:** [`managed_policy_check/`](../managed_policy_check) loads each file's policy
  document with the analyzer's loader, as an identity policy, and lists every policy the loader
  refuses and every file that isn't a policy. It never calls AWS.
- **Not copied:** MAMIP is GPL-licensed, so none of its files are in this repository. The check
  reads a local clone, and [its tests](../tests/test_managed_policy_check.py) use policy files of
  their own.

## Results

| | Files |
|---|---|
| In MAMIP's `policies/` folder | 1,735 |
| Policies | 1,733 |
| Loaded | 1,733 |
| Refused | 0 |
| Not policies | 2 |

- **Not policies:** MAMIP's files for `AWSCodePipelineFullAccess` and
  `AWSECRPullThroughCacheServiceRolePolicy` are empty, so there was nothing to load.
- **One policy twice:** `AWSCodeArtifactReadOnlyAccess.json` is a second copy of
  `AWSCodeArtifactReadOnlyAccess`, different only in its `CreateDate`. So the 1,733 files hold
  1,732 AWS managed policies, and that one loaded twice.
- **Default versions:** every one of the 1,733 is its policy's default version.
- **Before the change below,** the loader read 1,732 of the 1,733 and refused
  `AmazonTimestreamInfluxDBServiceRolePolicy`.

## AmazonTimestreamInfluxDBServiceRolePolicy

Its statement `DecryptPluginSecretStatement` allows `kms:Decrypt` on
`arn:*:kms:*:${aws:PrincipalAccount}:key/*`, with a policy variable in the account field, before
the ARN's fifth colon. AWS's docs say "You can't use a variable to replace parts of the ARN before
the fifth colon, such as the service or account", so the loader refused the whole policy:

```
AmazonTimestreamInfluxDBServiceRolePolicy statement 8 (Sid=DecryptPluginSecretStatement): 'Resource' entry 'arn:*:kms:*:${aws:PrincipalAccount}:key/*': policy variables can only be used in the resource part of an ARN, after the fifth colon
```

It's the only statement in all 1,733 policies with a variable there. The policy was checked against
AWS's own copy, and the analyzer now loads it and refuses only the requests that statement could
decide.
[AWS doc findings, entry 16](aws-doc-findings.md#16-a-policy-variable-before-an-arns-fifth-colon)
has the evidence, and the [design decisions](design-decisions.md#policy-variables) the rule.

## What the check shows, and what it doesn't
- **It shows** that the loader accepts every policy AWS ships. The loader checks a policy the way
  AWS checks one when it's saved, and refuses what the analyzer can't read. So a rule stricter than
  AWS's, a condition operator it doesn't know or a condition value it can't read would show up here
  as a refusal.
- **It doesn't show** that the analyzer evaluates these policies the way AWS does. Loading reads a
  policy's text, and no request is evaluated. Some refusals only come when a request is evaluated,
  such as a request on a KMS key, or one that a statement with a variable before an ARN's fifth
  colon could decide. Whether the analyzer's answers match AWS's is what
  [the simulator check](simulator-check.md) covers.
- **Identity policies only.** AWS managed policies are identity-based: they're attached to users,
  groups and roles, or used as permissions boundaries. The rules only SCPs and resource-based
  policies have aren't exercised.
- **MAMIP's copies.** Only `AmazonTimestreamInfluxDBServiceRolePolicy` was checked against AWS's
  own copy.
- **A snapshot.** AWS adds and changes managed policies, and MAMIP follows them. Rerun the check for
  the current set.

## Running it

```sh
git clone --depth 1 https://github.com/z0ph/MAMIP.git ~/MAMIP
python -m managed_policy_check ~/MAMIP
```

On 2026-12-24 it printed:

```
Policies loaded: 1,733 of 1,733
Policies refused: 0
Files that aren't policies: 2
  AWSCodePipelineFullAccess: the file is empty
  AWSECRPullThroughCacheServiceRolePolicy: the file is empty
```

It exits with 0 when every policy loads, 1 when the loader refuses one, and 2 when the folder it's
given has no `policies/` folder.
