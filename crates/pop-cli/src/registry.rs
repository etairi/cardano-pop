//! Issuer registry entries on chain (SPEC §6.1): finding an entry's UTxO by its NFT and checking
//! its datum.

use anyhow::{anyhow, bail, Context, Result};
use cip179::{Hash28, Hash32};
use pop_core::{FromPlutusData, IssuerDatum, PlutusData};

use crate::cardano::{Cli, Utxo};
use crate::ctx::Ctx;
use crate::deployment::Deployment;

/// A registry entry found at the registry address.
#[derive(Clone, Debug)]
pub struct Entry {
    /// The UTxO holding the NFT.
    pub utxo: Utxo,
    /// Its inline datum.
    pub datum: IssuerDatum,
    /// The NFT asset name.
    pub asset_name: Hash32,
}

impl Entry {
    /// The issuer key and `H(ipk)` after the off-chain trust check (SPEC §6.1; defence in depth:
    /// the registry checked `H(ipk)` at `Register`).
    pub fn issuer_public(&self) -> Result<pop_core::IssuerPublic> {
        self.datum.issuer_public().map_err(|e| anyhow!("registry entry {}: {e}", self.asset_name))
    }

    /// Whether `info` holds the issuer's authorization of this entry (SPEC §3.1).
    pub fn authorized(&self) -> bool {
        self.datum.authorization_ok(&self.asset_name.0)
    }
}

/// The registry entry `(R, asset_name)`, from the UTxOs at the registry address.
pub fn find_entry(ctx: &Ctx, d: &Deployment, asset_name: &Hash32) -> Result<Entry> {
    let utxos = Cli::new(ctx).utxos(&d.issuer_registry.address)?;
    let key = (d.registry_policy.to_hex(), asset_name.to_hex());
    let utxo = utxos
        .into_iter()
        .find(|u| u.assets.get(&key) == Some(&1))
        .ok_or_else(|| anyhow!("no registry UTxO holds the NFT {}.{} (is the issuer registered on this chain?)", key.0, key.1))?;
    let raw = utxo.inline_datum.as_ref().ok_or_else(|| anyhow!("registry UTxO {} has no inline datum", utxo.txin))?;
    let datum =
        IssuerDatum::from_plutus_data(&PlutusData::from_cbor(raw)?).with_context(|| format!("registry UTxO {} datum", utxo.txin))?;
    Ok(Entry { utxo, datum, asset_name: *asset_name })
}

/// `"<policy>.<asset name>"`.
pub fn parse_issuer_ref(s: &str) -> Result<cip179::IssuerRef> {
    let Some((p, a)) = s.split_once('.') else { bail!("expected <policy id>.<asset name>, got {s:?}") };
    Ok(cip179::IssuerRef {
        registry_policy: Hash28::from_hex(p).map_err(|e| anyhow!("policy id: {e}"))?,
        asset_name: Hash32::from_hex(a).map_err(|e| anyhow!("asset name: {e}"))?,
    })
}
