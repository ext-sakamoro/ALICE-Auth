//! The bytes the crate signs and the proofs it accepts, fixed so that a change of the curve library shows.
//!
//! - `RFC8032`: section 7.1 TEST 1-3, published values: the key and the signature are compared byte for byte.
//! - `IDS` / `SIGNATURES`: three seeds, three messages (empty, short, 300 bytes), recorded with
//!   ed25519-dalek 2.2.0.
//! - `PROOFS` (feature `nizk`): proofs recorded with curve25519-dalek 4.1.3. `prove` draws a random nonce,
//!   so a proof is not reproducible: the recorded ones must verify, alone and in a batch, and one changed
//!   bit, another message or another key must not.

use alice_auth::{ok, Identity};

fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), 2 * N, "{hex}");
    core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
}

fn message(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

/// (secret key, public key, message, signature)
const RFC8032: [(&str, &str, &str, &str); 3] = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
];

fn seeds() -> [[u8; 32]; 3] {
    [
        [7; 32],
        [0; 32],
        core::array::from_fn(|i| u8::try_from(i).unwrap().wrapping_mul(37).wrapping_add(11)),
    ]
}

fn messages() -> [Vec<u8>; 3] {
    [
        Vec::new(),
        b"alice-auth golden".to_vec(),
        (0..300u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect(),
    ]
}

/// The public key of each seed
const IDS: [&str; 3] = [
    "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",
    "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29",
    "24c3a494fa2299626644b965a9132da79cfe67151fdc42de600cf09097db8247",
];

/// The signature of each message under each seed
const SIGNATURES: [[&str; 3]; 3] = [
    [
        "4c359336805e0db35d333e85a786f0a297d1dee2ee64a5d2d696829fdb420d560155eddbd304e6d267016658f782f736d611ff98792c5134dd959187a3f30904",
        "c99a1210e8a949adf8869391f243e7892e25c920f8ba40aed5330a5ce0aa3948dd1581219046ab2bed80fb3471f45d4a9c93766b9dc8418685e7dc34e2faae04",
        "8b94edcf45c41b3ca405246f4ad505ed7a892da4825edc0767314d476ecf0f50f79fb9ec5f77bb9fccb95323d358ed912f7ccd5c376585c8562c069217e2db05",
    ],
    [
        "8f895b3cafe2c9506039d0e2a66382568004674fe8d237785092e40d6aaf483e4fc60168705f31f101596138ce21aa357c0d32a064f423dc3ee4aa3abf53f803",
        "22f0ab6044ebe2c03be8c7a0566ce819abc150637e343774f5b28739bbd7e61e8343011a0f6bafdee094b3ec3113578d758ddb25787895e23f2a40beb9577005",
        "ee20efb3c62f564ed19051dcdd79e7d5ce068554b05e32a65b3b2351d0ea60a55168397f0f38fa31efe7fc960c6ddc113b835179ee3972949354ada05b285009",
    ],
    [
        "2f2f609b3a023a5e950a69833a10094bf97519611328a75ca39969a62bd5dd33c2859b36edc4f88e93887a044453907f82542171ef3c4645827b46281ca8110e",
        "d66685aa3380d36503916e9604450136c2f0a54c1a25f4fbeefe1a68a64ea9ef023d53a84f252c35d53bde4b24921eeffae5d289c7b6190979aea30f33c0390f",
        "eda27f732b62d5311fa06b6c07a699e727f424d5a6486a2d8fe9660ab465561fb69395be6d88d554913eff28ccb3b83c1c9f4cb01777da885c7da1c2e3fa1801",
    ],
];

#[test]
fn the_rfc_8032_keys_and_signatures_are_reproduced() {
    for (secret, public, msg, signature) in RFC8032 {
        let identity = Identity::from_seed(&bytes(secret));
        assert_eq!(identity.id().as_bytes(), &bytes::<32>(public));
        let made = identity.sign(&message(msg)).unwrap();
        assert_eq!(made.as_bytes(), &bytes::<64>(signature), "{msg:?}");
        assert!(ok(&identity.id(), &message(msg), &made));
    }
}

#[test]
fn the_recorded_keys_and_signatures_are_reproduced() {
    let mut compared = 0;
    for ((seed, id), row) in seeds().iter().zip(IDS).zip(SIGNATURES) {
        let identity = Identity::from_seed(seed);
        assert_eq!(identity.id().as_bytes(), &bytes::<32>(id));
        for (msg, signature) in messages().iter().zip(row) {
            let made = identity.sign(msg).unwrap();
            assert_eq!(
                made.as_bytes(),
                &bytes::<64>(signature),
                "{id} {}",
                msg.len()
            );
            assert!(ok(&identity.id(), msg, &made));
            compared += 1;
        }
    }
    assert_eq!(compared, 9);
}

#[cfg(feature = "nizk")]
mod proofs {
    use super::{bytes, messages, seeds, IDS};
    use alice_auth::nizk::{prove, verify_batch, verify_proof, SchnorrProof};
    use alice_auth::{AliceId, Identity};

    /// A proof of each message under each seed
    const PROOFS: [[&str; 3]; 3] = [
        [
            "3579c1fbb41220025c65b47ba813af45e08d6fe5fae05e4085d6d03c69efab22e963925be699f00aa79e5dfaeb62b50ef8fa7d77e1b50b19c5d819a4e15ff605",
            "2a7c58ecb58cc677680a8079b8c1c1e184d3c3b5e43ca5b63c93a6b4e3b260f157cc48d93f894e92483f3748a0170d008aa40d96f1284ccdd494b07ba8a8880b",
            "735be6b1a9a4c86fa42de3b80a554e8e6350875c026289e67b39c305bcb40d80fcf46c2bdc30c6d5d3161e3641ebcd3bff28f98fa27cd40012f12e052be80e0f",
        ],
        [
            "4218b53cf8b20a17a9efc2c86e4e82a820ca210ef16e96d2c6a3dbc02a49eb1c114407380bd206db70f4e1c34744aed864b2195ee93cdff7cbe51568c84c1400",
            "e821492a101df9829ef568572b7dcbb953079b0fae0c761aa7cc222a965594909532a635d440701986213d6495f137f9d753332757c15af515aa655e163e260b",
            "86f04edbc64f7b440b12fbce250372d73295a62b9a73371160d957ee337c74553b499fe0adb7c07845003dc5de51a61bc7486d348aba8bbdabd48d43c0c8810e",
        ],
        [
            "f91a7787b006355cf1d49f51d88735ec0da3c18fcce36d3a2166ed3446d16a6558bbd3caa862aefa707cde33aa218f0a56bc8f0b4732c3b34f7e637b8e05220f",
            "5ea29c82567addfe0b1f905ccb5ccc13e30c89e20fc93570444ea34b8f1591611345b44a547b96eb1bdd7079a8c50c5c019d1352622d630fa4c2a7b81be8f506",
            "cf3eaaf9d1d0b8203a6dccdcc7f4194619b2f8c903ce179527b165149d653d0b8a1af32e7681188319e70b27428f0f27d606ef5711ab885e4b49ba6b9c73fd05",
        ],
    ];

    fn id(k: usize) -> AliceId {
        AliceId::new(bytes(IDS[k]))
    }

    fn proof(k: usize, j: usize) -> SchnorrProof {
        SchnorrProof::from_bytes(&bytes(PROOFS[k][j]))
    }

    #[test]
    fn the_recorded_proofs_verify_alone_and_in_a_batch() {
        let msgs = messages();
        let ids: Vec<AliceId> = (0..3).map(id).collect();
        let proofs: Vec<Vec<SchnorrProof>> = (0..3)
            .map(|k| (0..3).map(|j| proof(k, j)).collect())
            .collect();
        let mut items: Vec<(&AliceId, &[u8], &SchnorrProof)> = Vec::new();
        for k in 0..3 {
            for j in 0..3 {
                assert!(verify_proof(&ids[k], &msgs[j], &proofs[k][j]), "{k} {j}");
                items.push((&ids[k], &msgs[j], &proofs[k][j]));
            }
        }
        assert_eq!(items.len(), 9);
        assert!(verify_batch(&items));
        // one proof under the message of another: the whole batch is refused
        items[4].1 = &msgs[2];
        assert!(!verify_batch(&items));
    }

    #[test]
    fn a_changed_bit_another_message_or_another_key_is_refused() {
        let msgs = messages();
        let (key, good) = (id(0), proof(0, 1));
        for bit in 0..512 {
            let mut b = good.to_bytes();
            b[bit / 8] ^= 1 << (bit % 8);
            assert!(
                !verify_proof(&key, &msgs[1], &SchnorrProof::from_bytes(&b)),
                "bit {bit}"
            );
        }
        assert!(!verify_proof(&key, &msgs[0], &good));
        assert!(!verify_proof(&id(1), &msgs[1], &good));
    }

    #[test]
    fn a_new_proof_verifies_under_the_recorded_key() {
        for (k, seed) in seeds().iter().enumerate() {
            let made = prove(&Identity::from_seed(seed), b"new").unwrap();
            assert!(verify_proof(&id(k), b"new", &made));
        }
    }
}
