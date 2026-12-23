# Your Own Detection Rules

pqaudit knows the common cryptography libraries of twelve languages. For one it does not know, such as an in-house wrapper, write a small JSON file. It takes no Python and no regular expressions.

```json
{
  "rules": [
    {
      "language": "java",
      "name": "Vault.signRsa",
      "finds": "rsa",
      "note": "in-house signer",
      "examples": ["Vault.signRsa(data)"],
      "not_found": ["other.signRsa(data)"]
    },
    {
      "language": ["python", "typescript"],
      "name": "vault.digest",
      "argument": 0,
      "examples": [{"code": "vault.digest('sha1', data)", "finds": "sha-1"}]
    }
  ]
}
```

```bash
pqaudit check-rules our-rules.json
pqaudit audit --path . --rules our-rules.json
```

Or name the file in `pqaudit.toml`:

```toml
[audit]
rules = ["our-rules.json"]
```

## Fields

| Field | Meaning |
|---|---|
| `language` | `java`, `kotlin` (also for Scala), `go`, `c/c++`, `javascript` (also `typescript`), `rust`, `c#`, `php`, `ruby`, `swift`, `solidity` or `python`. A list works too |
| `name` | The function, class or constant, with what stands before it: `Vault.signRsa`. `Vault.sign*` is every name that starts so, and `Vault.*` every member |
| `finds` | The algorithm, or a list of them. `pqaudit classify --list` shows the names |
| `argument` | Instead of `finds`: which argument holds the algorithm's name, counted from 0. Variables and constants are followed to their value |
| `called` | `false` for a constant or a type, which is used without brackets. The default is `true` |
| `note` | A few words that are shown with the finding |
| `examples` | Code the rule has to find. `check-rules` runs every one, and a rule without an example does not pass |
| `not_found` | Code the rule must not find |

## What to Expect

- Rules from a file only add findings. They never replace or hide what the built-in rules report, so a file cannot make a scan look better than it is.
- Code is read the way pqaudit reads it everywhere: comments and strings are not calls, and `# pqaudit: ignore reason="..."` works.
- A mistake in a file stops the scan with the number of the rule and the field, so a typo cannot pass unseen.

## Share One

If the library is public, others need the rule too. Put the file in [`pqaudit/rules/community/`](https://github.com/techwithshadab/pqaudit/tree/main/pqaudit/rules/community) and open a pull request. CI runs the examples, and the files there are always on. [`java-tink.json`](https://github.com/techwithshadab/pqaudit/blob/main/pqaudit/rules/community/java-tink.json) is a complete one, for Google Tink.
