Policy
------

- Multisig keys that no signature in the spend proves now also add up across
  a transaction's inputs: each input's script adds the keys it leaves unproven
  past 7, and every key past 16 over the transaction counts as 33 data carrier
  bytes toward `-datacarriersize`. A batch of 2-of-3, or of Liquid's 11-of-15
  with its recovery path, adds nothing however many inputs it has. At the
  default `-datacarriersize`, seven or more inputs of a script that leaves 10
  keys unproven are refused in one transaction, and so are 19 or more of a
  script that leaves 8, such as a 5-of-9 with a 3-of-4 recovery. The new
  `-rejectunprovenkeys` option (default: 1, reset by `-corepolicy`) turns
  this off; the count within each script is unchanged.
