pub mod anchors {
    pub const CLIENT_ONLY: bool = cfg!(feature = "client-only");
}

pub mod keys {
    pub use ::hbb_common::ResultType;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum KeyRole {
        Device,
        Operator,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum KeyAlg {
        EcdsaP256Sha256,
        RsaPkcs1Sha256,
    }

    pub trait ZtKey: Send + Sync {
        fn role(&self) -> KeyRole;
        fn alg(&self) -> KeyAlg;
        fn spki(&self) -> &[u8];
        fn sign(&self, message: &[u8]) -> ResultType<Vec<u8>>;
    }
}
