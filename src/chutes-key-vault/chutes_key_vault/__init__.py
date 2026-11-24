"""chutes-key-vault: the blind key service for Chutes-managed container-volume keys.

A Confidential Space container on Intel TDX. It makes each volume key inside the TD, hands out
only blobs wrapped under a key derived from its master key, and releases a volume key only to an
attested guest whose measurements are in the signed site trust catalog, sealed to a key that exists
only inside that guest. The master key is restored on every boot from a Cloud KMS backup that is
released only to the published image digest.
"""

__version__ = "0.1.1"
