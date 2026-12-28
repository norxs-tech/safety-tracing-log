# Threats and failures

What can go wrong with the record of an intervention, what the library does about it, and what
stays with the integrator. The requirements are in
[evidence/requirements.toml](../evidence/requirements.toml), their links to design and tests in
the [traceability matrix](traceability.md).

## 1. What has to be protected

| Asset | Property |
|---|---|
| Records of interventions | Complete, unaltered, in order, available for five years |
| Approved values of safety parameters and digests of safety software | The machine uses these and no others |
| Device key | Known to the manufacturer only; the device replaces it after the first record |
| Ability to change a parameter with an approval | Not blocked by somebody without one |

## 2. Who or what is considered

| | Actor | Means |
|---|---|---|
| A1 | Operator or service technician who wants to hide an intervention | Service interface, valid access to the machine, no approval for this change |
| A2 | Attacker in the network of the plant | Any number of requests to the service interface, recorded traffic |
| A3 | Attacker with the opened device | Reads and writes the flash of the log, exchanges it, reads the secure storage at one moment |
| A4 | Somebody who had an approval once | Old approvals and their proofs |
| F1 | Power failure | At any moment, several times in a row |
| F2 | Defects of flash, secure storage, clock or object storage | Error status at any call, wrong content |

An attacker who controls the firmware is outside this analysis. Such an attacker does not have
to ask the library. Secure boot and access protection of the debug port answer this case and
belong to the device.

## 3. Attacks and failures

| | Attack or failure | Measure | Requirement |
|---|---|---|---|
| T01 | A record is changed in flash | Digest chain up to the anchor, tag with a key per record | R01 |
| T02 | A record is removed, repeated or moved | Number and digest of the previous record | R01 |
| T03 | The newest records are cut off or an older copy of the flash is put back | Number and digest of the newest record in the secure storage; sealed statement with a nonce for remote readers | R03, R14 |
| T04 | The flash of another device is put in | The chain starts with the identity of the device, the anchor holds its end | R03 |
| T05 | The log is deleted and a new one is started | Creation is refused while an anchor exists; an unreadable anchor is an error and not a missing one | R05 |
| T06 | The current key is read from the device and used to rewrite old records | Each key is derived from the one before it. The old one is overwritten, and no function leaves a part of it on the stack | R02 |
| T07 | A parameter is changed without an approval | Proof over device, number, person, object, old and new value | R08 |
| T08 | An approval is used twice or on another machine | The number of the change and the identity of the device are part of the message | R08 |
| T09 | An approved value is dangerous by mistake | Limits per object, change only in a safe state | R09 |
| T10 | A parameter or image is changed around the library, also back to a value that was approved before | Comparison with the last approved value at each start; the anchor says whether a change was interrupted | R11 |
| T11 | Requests without approval fill the log until nothing can be recorded | Only the first, second, fourth, eighth … refusal is written; three quarters of the log are the limit for everything that needs no approval | R10 |
| T12 | The log is damaged on purpose to get rid of it | The machine stops; a restart needs an approval, and the damaged part is kept | R12 |
| T13 | The clock is set forward to release records early | Only a trusted time counts; see section 4 | R06 |
| T14 | Data is written into the blank part of the flash | The slots are skipped, and the log says which | R01, R04 |
| T15 | Power fails while a record is written | The record counts with the anchor; the start completes or skips it | R04 |
| T16 | Power fails between record and change | The record exists first; the start applies the approved value | R07 |
| T17 | A driver reports an error, or reports success without effect | Every write is read back; every error leads to a stopped guard | R15 |
| T18 | Records are released while they hold the only copy of an approved value | The value is recorded again before | R13 |

## 4. What remains

These points are not solved by the library. The [integration guide](integration.md) turns them
into conditions.

1. **The present key.** Whoever reads the secure storage can seal new records from then on. The
   records that exist stay protected. A device whose secure element never gives the key away does the
   derivation and the seal in the element. The key is used in three functions of `src/stl_format.c`:
   `stl_format_seal()`, `stl_format_next_key()` and `stl_format_put_statement()`.
2. **The clock.** Whoever controls the trusted time can bring a release forward. The time source
   has to be authenticated, and setting the clock should be recorded with `stl_log_append()`.
3. **The name in a refused request.** It is what the request claims. Nothing proves it.
4. **The count of refused requests** starts at zero with each start of the device.
5. **A marginal write.** A slot whose programming was interrupted can read as blank and still
   hold weak cells. The library reads every record back after writing it, but it cannot see the
   margin of a cell. Flash with ECC reports this case.
6. **Interventions without power.** A change made while the device is off is found at the next
   start, not at the time it is made. The record says when it was found.
