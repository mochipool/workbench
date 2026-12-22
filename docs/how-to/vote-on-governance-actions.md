# Vote on governance actions

This guide votes on an open governance action with `spo`, as a pool, a DRep or a committee member, and shows how to judge the document behind the action.

## Prerequisites

* A workspace in online or light mode. `spo vote create` needs the chain and is refused offline; `spo vote submit` also queues for an offline workspace.
* The voter's key in the workspace: the pool's cold key, a DRep key (`spo drep keys generate`) or a committee hot key.
* A payment address with ADA for the fee.

## Steps

1. List the open actions and the votes so far:

   ```sh
   spo vote tally
   ```

2. Create the vote:

   ```sh
   spo vote create mypool all
   ```

   You are asked for each open action. To vote on one action without a question, name it and give the decision: `spo vote create mypool ACTION-ID yes`.

3. Read who signed the action's document before you answer:

   ```
   Action 1b2c...#0
     anchor doc    VERIFIED: 2 author signatures, over the whole text
     anchor doc    signature valid, key 7ea0... (ed25519), claims the name "Ryan Williams"
     anchor doc    signature valid, key 91c4... (CIP-0008), claims the name "Example DAO"
     anchor doc    a signature proves the key only: anybody can write any name, so compare the key with one you have from the author
   ```

   * `VERIFIED` means that the holders of these keys signed this text. Anybody can sign with a new key and write a known name next to it. Compare the key with one the author published elsewhere, or with an earlier document of the same author.
   * `NOT VERIFIED` means that nothing in the document is known to be from the named authors. The reason follows. `not signed: body.amount` means that this field can have been changed after the authors signed.
   * `UNSIGNED` means that the document names no author.

4. If you named one action and its document is not verified, the command refuses and says why. Read the document yourself. To vote all the same:

   ```sh
   spo vote create mypool ACTION-ID no --anchor-unverified
   ```

5. Submit the vote files that the command named:

   ```sh
   spo vote submit PAYER mypool_261222101500.pool.vote
   ```

   The summary lists each vote. The default answer is No.

6. Check that the vote counts:

   ```sh
   spo vote tally ACTION-ID
   ```

## Give your reasons with the vote

1. Write a CIP-100 document (CIP-136 for a committee member) and sign it. `spo` checks signatures and makes none; `cardano-signer sign --cip100` does.
2. Publish the document, then name it: `spo vote create mypool ACTION-ID yes --anchor-url https://example.org/reasons.jsonld`.

`spo` downloads the document, records its hash and checks your signature. A document that does not verify is refused, so you see a mistake before the vote is on chain. An unsigned document needs `--anchor-unverified`.

## See also

* [`vote create` and the anchor options](../reference/spo-cli.md#vote-create-vote-submit-vote-tally)
* [What is checked, and its bounds](../../spec/extensions/Xanchor.md)
