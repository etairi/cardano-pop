//! Shared fixtures for the integration tests: one issuer, one holder, one credential, one survey.
//!
//! All randomness here comes from a **test-only fixed seed** (`ChaCha8Rng::from_seed(seed)`), so
//! that failures are reproducible. Production code paths take `OsRng`.

#![allow(dead_code)]

use pop_core::circuit::{build_witness, AttestCircuit, AttestPublic};
use pop_core::credential::Credential;
use pop_core::issuance::{issue, HolderSecrets, IssuePolicy, IssueRequest, IssuerSecret, MockPav, RequestedAttributes};
use pop_core::statement::{days_from_civil, Date, SurveyRef};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;

pub const KH: [u8; 28] = [0x4b; 28];

pub struct Fixture {
    pub rng: ChaCha8Rng,
    pub issuer: IssuerSecret,
    pub holder: HolderSecrets,
    pub credential: Credential,
    pub survey: SurveyRef,
    pub kh: [u8; 28],
    pub today: u32,
}

impl Fixture {
    /// Issuer and holder from the test-only seed `[seed; 32]`; the holder was born on
    /// 2000-06-15 (adult since 2018-06-15) and the credential, issued on 2026-01-01, is valid for
    /// 365 days; the vote happens on 2026-10-02.
    pub fn new(seed: u8) -> Self {
        Self::custom(seed, "2000-06-15", days_from_civil(2026, 1, 1) as u32, 365, days_from_civil(2026, 10, 2) as u32)
    }

    /// Like [`Fixture::new`] with a chosen date of birth (`YYYY-MM-DD`), issuance day, validity
    /// (the credential's `expiry` is `issued_on + validity_days`) and vote day `today`. The random
    /// draws happen in the same order as in [`Fixture::new`].
    pub fn custom(seed: u8, date_of_birth: &str, issued_on: u32, validity_days: u32, today: u32) -> Self {
        let mut rng = ChaCha8Rng::from_seed([seed; 32]);
        let issuer = IssuerSecret::generate(&mut rng);
        let holder = HolderSecrets::generate(&mut rng);
        let attrs = RequestedAttributes { name: "Alice".into(), date_of_birth: Date::parse(date_of_birth).unwrap(), citizenship: 1 };
        let req = IssueRequest::new(&holder, &issuer.pk, attrs, "passport:ALICE-1", &mut rng);
        let credential =
            issue(&issuer, &req, &mut MockPav::in_memory(), IssuePolicy { today: issued_on, validity_days }, &mut rng).unwrap();
        let survey = SurveyRef { tx_id: [0x5e; 32], index: 3 };
        Fixture { rng, issuer, holder, credential, survey, kh: KH, today }
    }

    pub fn witness(&mut self) -> (AttestCircuit, AttestPublic) {
        build_witness(&self.credential, &self.holder, &self.survey, &self.kh, self.today, &mut self.rng).unwrap()
    }

    pub fn witness_on(&mut self, today: u32) -> (AttestCircuit, AttestPublic) {
        build_witness(&self.credential, &self.holder, &self.survey, &self.kh, today, &mut self.rng).unwrap()
    }
}
