# Key ceremony

Milestone 1 asks for "the HSM is provisioned and the registry and Sender Pass signing keys are created in a recorded key ceremony", with the record in the shared folder. This document is the procedure. `scripts/key-ceremony-rehearsal.sh` runs the same commands against SoftHSM so the steps are tested before the real one; its output is a rehearsal record, not the ceremony.

**Status:** procedure written and rehearsed on SoftHSM (docs/evidence/m1/key-ceremony-rehearsal.log). **GAP**: the real ceremony needs an HSM chosen and live at the host, an offline machine for the registry root, and the people below. Until then no production key exists.

## Keys created

| Key | What it signs | Where it is made and kept | Command |
|---|---|---|---|
| Registry root (hybrid P-256 and ML-DSA-65) | Every registry release; its public key is built into the apps | On an offline machine, as a file that never touches a network. **GAP (SR-10)**: not in an HSM, because the HSMs we can use today do not hold ML-DSA keys through PKCS#11 (VERIFY with the chosen vendor) | `sentinel registry keygen --out root.key` |
| Institution signing key (P-256), one per institution | Beacons, Sender Passes, enrollment links | Inside the HSM, sensitive and never extractable (docs/BREACH-CONTAINMENT.md section 3.4) | `sentinel-beacon-svc --pkcs11-key LABEL --pkcs11-provision` |
| Assistant signing key (P-256), one per automated assistant | That assistant's Sender Passes | Inside the HSM, as above | `--agent-pkcs11-key AGENT_ID=LABEL` with `--pkcs11-provision` |

The test institution used in milestone 3 gets its keys the same way; a real institution's keys are made in its own ceremony, with its own staff.

## People

- **Ceremony administrator** (K6 Labs): runs every command, reads each output aloud.
- **Two witnesses** (one from Project ROBZ): check each step against this document and sign the record.
- **Recorder**: films the screens and the room for the whole ceremony, and keeps the record sheet.

Nobody holds an HSM PIN and the offline root key alone. PINs are written only on the PIN sheets, sealed in tamper-evident envelopes in front of the witnesses.

## Before the day

1. The HSM is initialised by its vendor's procedure (security officer PIN set, audit logging on, clock set). Vendor steps are not in this document (VERIFY once the HSM is chosen).
2. The offline machine: freshly installed, network hardware removed or disabled, full-disk encryption on. Copy in a release build of `sentinel` and `sentinel-beacon-svc` (built with `--features pkcs11`) and record their SHA-256 hashes; compare against hashes built independently from the same commit.
3. Print the record sheet (below), one copy per witness.

## Steps

1. Start recording. State the date, time, place, people present and the commit the tools were built from.
2. Show the tool hashes on screen; witnesses compare them with the sheet.
3. **Institution and assistant keys.** On the host connected to the HSM, with `SENTINEL_PKCS11_MODULE`, `SENTINEL_PKCS11_TOKEN` and `SENTINEL_PKCS11_PIN_FILE` set:
   ```
   sentinel-beacon-svc --institution <id> --pkcs11-key <id>-signing-<year> \
       --agent-pkcs11-key <assistant-id>=<assistant-id>-<year> --pkcs11-provision --api-key-file <file>
   ```
   It creates each key inside the token and prints each public key and key id. Read the key ids aloud; the recorder copies them to the sheet.
4. Run the same command again: it must refuse ("already exists"), showing no key is replaced silently.
5. Start the service once with the same labels (without `--pkcs11-provision`): it must report each key as "sensitive, never extractable", or refuse it.
6. **Registry root.** On the offline machine: `sentinel registry keygen --out root.key`. Read the public key id from `root.key.pub.json` aloud. Make the agreed number of encrypted copies of `root.key` on separate media, seal each, record serials.
7. Write the public key files (never `root.key`) to removable media for the apps and the registry.
8. Record the SHA-256 of every public key file on the sheet.
9. Witnesses sign the sheet. Stop recording; the video's SHA-256 goes on the sheet as well.
10. Put the sheet scan, the video hash, the public key files and the tool hashes in the shared folder.

## Record sheet

| Field | Value |
|---|---|
| Date, time, place | |
| People present and roles | |
| Tool commit and SHA-256 of each binary | |
| HSM make, model, firmware, serial | |
| Institution key label and key id | |
| Assistant key labels and key ids | |
| Re-provision refused (step 4) | yes / no |
| Keys reported never extractable (step 5) | yes / no |
| Registry root public key id | |
| Root key copies: media serials and holders | |
| SHA-256 of each public key file | |
| SHA-256 of the recording | |
| Witness signatures | |

## After the ceremony

- Changing a key: a new ceremony; the old key is revoked through the registry (`revoked`) and, if misused, by an emergency stop (docs/BREACH-CONTAINMENT.md section 3.1).
- The HSM's own audit log is kept with the operations records (docs/OPERATIONS.md).
