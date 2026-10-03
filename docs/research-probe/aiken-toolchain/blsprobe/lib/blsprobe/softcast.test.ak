use blsprobe/pop.{IssuerRegistryDatum}

test softcast_data_to_custom_type() {
  let raw: Data =
    IssuerRegistryDatum {
      issuer_pk_x: 1,
      prf_base_x: 2,
      prf_base_y: 3,
      revocation_root: #"",
    }
  if raw is d: IssuerRegistryDatum {
    d.issuer_pk_x == 1
  } else {
    False
  }
}

test softcast_rejects_other_shape() {
  let raw: Data = 42
  if raw is IssuerRegistryDatum {
    False
  } else {
    True
  }
}
