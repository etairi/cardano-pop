use aiken/collection/list
use aiken/collection/pairs
use aiken/interval.{Finite}
use cardano/address.{Credential, Script}
use cardano/assets.{PolicyId}
use cardano/certificate.{Certificate, RegisterCredential, UnregisterCredential}
use cardano/transaction.{
  InlineDatum, Input, NoDatum, Output, OutputReference, Transaction, Withdraw,
}
use blsprobe/groth16.{Proof, VerificationKey}
use blsprobe/pop.{IssuerRegistryDatum, VoteRedeemer, registry_asset_name}
use blsprobe/vote_vectors as vv

/// "One person, one vote" check, run through the withdraw-zero pattern: the vote transaction
/// withdraws 0 lovelace from this script's (registered) reward account, with the vote + proof
/// as redeemer, and the issuer registry UTxO as a reference input.
validator pop_vote(
  registry_policy: PolicyId,
  vk: VerificationKey,
  voting_deadline: Int,
) {
  withdraw(redeemer: VoteRedeemer, account: Credential, self: Transaction) {
    // sanity: we are run for a script credential (our own)
    expect Script(_own_hash) = account

    // 1. issuer registry: reference input holding the registry NFT, with an inline datum
    expect Some(registry) =
      list.find(
        self.reference_inputs,
        fn(input) {
          assets.quantity_of(
            input.output.value,
            registry_policy,
            registry_asset_name,
          ) == 1
        },
      )
    expect InlineDatum(raw_datum) = registry.output.datum
    expect datum: IssuerRegistryDatum = raw_datum

    // 2. the whole validity interval must end before the voting deadline (POSIX ms)
    expect Finite(upper) = self.validity_range.upper_bound.bound_type
    expect upper <= voting_deadline

    // 3. Groth16 proof over [ipk_x, digest(vote), nullifier, prf_base_x, prf_base_y]
    groth16.verify(
      vk,
      redeemer.proof,
      [
        datum.issuer_pk_x,
        pop.statement_digest(redeemer.payload),
        redeemer.nullifier,
        datum.prf_base_x,
        datum.prf_base_y,
      ],
    )
  }

  publish(_redeemer: Data, certificate: Certificate, _self: Transaction) {
    when certificate is {
      // allow (re-)registration of the reward account
      RegisterCredential { .. } -> True
      // forbid unregistration (anyone could otherwise collect the deposit refund and
      // disable voting) and any delegation certificate
      _ -> False
    }
  }

  // Demo of the withdraw-zero delegation from a spend handler: spending a UTxO locked at this
  // script is allowed iff the same script's withdraw handler runs in the transaction (i.e. its
  // credential is in `withdrawals`); it also shows how to read another purpose's redeemer.
  spend(
    _datum: Option<Data>,
    _redeemer: Data,
    own_ref: OutputReference,
    self: Transaction,
  ) {
    expect Some(own_input) = transaction.find_input(self.inputs, own_ref)
    expect Script(own_hash) = own_input.output.address.payment_credential
    let own_stake = Script(own_hash)
    expect pairs.has_key(self.withdrawals, own_stake)
    expect Some(raw) = pairs.get_first(self.redeemers, Withdraw(own_stake))
    expect _vote: VoteRedeemer = raw
    True
  }

  else(_) {
    fail
  }
}

// ============================================================================ tests

const t_policy: PolicyId = #"0a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425"

const t_own: Credential =
  Script(#"c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadb")

const t_deadline: Int = 1_800_000_000_000

const t_vk: VerificationKey =
  VerificationKey {
    alpha_g1: vv.vote_vk_alpha_g1,
    beta_g2: vv.vote_vk_beta_g2,
    gamma_g2: vv.vote_vk_gamma_g2,
    delta_g2: vv.vote_vk_delta_g2,
    ic: vv.vote_vk_ic,
  }

const t_payload: ByteArray =
  #"6369703137397c7375727665793d21149c78c68d538a4bd6a32b80e901760376ce15a323d9a1b935419031e0aa847c616e737765723d01"

const t_nullifier: Int =
  20124730482810527670873596169286861630329781551143061000926515885646202646163

const t_registry_datum: IssuerRegistryDatum =
  IssuerRegistryDatum {
    issuer_pk_x: 42168709487889674235322104874827052017472752151293961371395765424013060335037,
    prf_base_x: 20340567313154069491408050100015477054890556920387414260250912432993683405497,
    prf_base_y: 28274622734998124388323555544474860176662733754340400928800871873131202432900,
    revocation_root: #"",
  }

fn t_redeemer(payload: ByteArray, nullifier: Int) -> VoteRedeemer {
  VoteRedeemer {
    payload,
    nullifier,
    proof: Proof { a: vv.vote_proof_a, b: vv.vote_proof_b, c: vv.vote_proof_c },
  }
}

fn t_registry_input(datum: Data) -> Input {
  Input {
    output_reference: OutputReference {
      transaction_id: #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      output_index: 0,
    },
    output: Output {
      address: address.from_script(
        #"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      ),
      value: assets.merge(
        assets.from_lovelace(2_000_000),
        assets.from_asset(t_policy, registry_asset_name, 1),
      ),
      datum: InlineDatum(datum),
      reference_script: None,
    },
  }
}

fn t_tx(upper: Int) -> Transaction {
  Transaction {
    ..transaction.placeholder,
    reference_inputs: [t_registry_input(t_registry_datum)],
    withdrawals: [Pair(t_own, 0)],
    validity_range: interval.between(upper - 600_000, upper),
  }
}

test vote_valid_proof() {
  pop_vote.withdraw(
    t_policy,
    t_vk,
    t_deadline,
    t_redeemer(t_payload, t_nullifier),
    t_own,
    t_tx(t_deadline - 1),
  )
}

test vote_other_payload_rejected() fail {
  pop_vote.withdraw(
    t_policy,
    t_vk,
    t_deadline,
    t_redeemer(#"6369703137397c00", t_nullifier),
    t_own,
    t_tx(t_deadline - 1),
  )
}

test vote_other_nullifier_rejected() fail {
  pop_vote.withdraw(
    t_policy,
    t_vk,
    t_deadline,
    t_redeemer(t_payload, t_nullifier + 1),
    t_own,
    t_tx(t_deadline - 1),
  )
}

test vote_nullifier_plus_r_rejected() fail {
  pop_vote.withdraw(
    t_policy,
    t_vk,
    t_deadline,
    t_redeemer(t_payload, t_nullifier + groth16.scalar_field_order),
    t_own,
    t_tx(t_deadline - 1),
  )
}

test vote_after_deadline_rejected() fail {
  pop_vote.withdraw(
    t_policy,
    t_vk,
    t_deadline,
    t_redeemer(t_payload, t_nullifier),
    t_own,
    t_tx(t_deadline + 1),
  )
}

test vote_unbounded_validity_rejected() fail {
  let tx = Transaction { ..t_tx(t_deadline - 1), validity_range: interval.everything }
  pop_vote.withdraw(t_policy, t_vk, t_deadline, t_redeemer(t_payload, t_nullifier), t_own, tx)
}

test vote_without_registry_rejected() fail {
  let tx = Transaction { ..t_tx(t_deadline - 1), reference_inputs: [] }
  pop_vote.withdraw(t_policy, t_vk, t_deadline, t_redeemer(t_payload, t_nullifier), t_own, tx)
}

test publish_register_ok() {
  pop_vote.publish(
    t_policy,
    t_vk,
    t_deadline,
    Void,
    RegisterCredential { credential: t_own, deposit: Never },
    transaction.placeholder,
  )
}

test publish_unregister_rejected() {
  !pop_vote.publish(
    t_policy,
    t_vk,
    t_deadline,
    Void,
    UnregisterCredential { credential: t_own, refund: Never },
    transaction.placeholder,
  )
}

test spend_requires_withdrawal() {
  let own_ref =
    OutputReference {
      transaction_id: #"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
      output_index: 1,
    }
  expect Script(own_hash) = t_own
  let own_input =
    Input {
      output_reference: own_ref,
      output: Output {
        address: address.from_script(own_hash),
        value: assets.from_lovelace(5_000_000),
        datum: NoDatum,
        reference_script: None,
      },
    }
  let redeemer: Data = t_redeemer(t_payload, t_nullifier)
  let tx =
    Transaction {
      ..transaction.placeholder,
      inputs: [own_input],
      withdrawals: [Pair(t_own, 0)],
      redeemers: [Pair(Withdraw(t_own), redeemer)],
    }
  pop_vote.spend(t_policy, t_vk, t_deadline, None, Void, own_ref, tx)
}
