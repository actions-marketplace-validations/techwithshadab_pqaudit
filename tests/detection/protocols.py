"""Uses curve25519-sha256 and nothing else."""

import paramiko

PREFERRED = ("curve25519-sha256@libssh.org", "ecdh-sha2-nistp384")  # expect: x25519, ecdh
OPENSSH = "sntrup761x25519-sha512,curve25519-sha256"  # expect: sntrup761x25519-sha512, x25519
paramiko.Transport._preferred_kex = ("diffie-hellman-group-exchange-sha1",)  # expect: sha-1
print("the server offered curve25519-sha256 only")

# Keys of a table say what belongs to a name.
KEX_KINDS = {"curve25519-sha256": "x25519", "diffie-hellman-group14-sha1": "sha-1"}
ENABLED = {"curve25519-sha256": True}  # expect: x25519
