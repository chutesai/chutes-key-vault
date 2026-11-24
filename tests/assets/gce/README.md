# GCE firmware endorsement vector

`0e017d2f….binarypb` is Google's `VMLaunchEndorsement` of the June 2026 GCE firmware build
`a315a017…`, named by the 2-vCPU SEV-SNP MEASUREMENT Google indexes it under, as served from
`https://storage.googleapis.com/gce_tcb_integrity/`. `test_firmware.py` verifies it under the GCE
confidential-computing TCB root that `chutes_attest.gce_endorsement` embeds. Its sha256 is
`9319e8098b1553040ca25889825037c168d3cc413912dfc243dcf7b6f73b173b`.
