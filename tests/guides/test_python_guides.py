import datetime
import os
import subprocess
import tempfile
import unittest

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID


class PythonPQCGuidesTest(unittest.TestCase):
    def test_mlkem768_tuple_order_seed_reload_and_implicit_rejection(self) -> None:
        priv = mlkem.MLKEM768PrivateKey.generate()
        seed = priv.private_bytes_raw()
        self.assertEqual(len(seed), 64)

        reloaded = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)
        pub = reloaded.public_key()
        self.assertEqual(len(pub.public_bytes_raw()), 1184)

        # Verify exact tuple order documented in /guides/python-cryptography-pqc.md: (ss, ct)
        ss, ct = pub.encapsulate()
        self.assertEqual(len(ss), 32)
        self.assertEqual(len(ct), 1088)
        self.assertEqual(reloaded.decapsulate(ct), ss)

        # FIPS 203 implicit rejection: 1-bit flip returns a different 32-byte key with no exception
        tampered = bytes([ct[0] ^ 1]) + ct[1:]
        bad_ss = reloaded.decapsulate(tampered)
        self.assertEqual(len(bad_ss), 32)
        self.assertNotEqual(bad_ss, ss)

        # AEAD rejects the implicit-rejection key
        k_good = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"cryptodoom-v1").derive(ss)
        k_bad = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"cryptodoom-v1").derive(bad_ss)
        nonce = os.urandom(12)
        encrypted = AESGCM(k_good).encrypt(nonce, b"secret", b"v1:mlkem768")
        with self.assertRaises(InvalidTag):
            AESGCM(k_bad).decrypt(nonce, encrypted, b"v1:mlkem768")

    def test_mldsa65_negative_gate_x509_and_openssl_interop(self) -> None:
        priv = mldsa.MLDSA65PrivateKey.generate()
        pub = priv.public_key()
        msg = b"cryptodoom-python-mldsa65-interop"
        sig = priv.sign(msg)
        self.assertEqual(len(sig), 3309)
        pub.verify(sig, msg)

        # Mandatory 5-point negative verification gate:
        flipped_sig = bytes([sig[0] ^ 1]) + sig[1:]
        flipped_msg = bytes([msg[0] ^ 1]) + msg[1:]
        for bad_sig, bad_msg in [
            (b"", msg),
            (sig[:-1], msg),
            (sig + b"\x00", msg),
            (flipped_sig, msg),
            (sig, flipped_msg),
        ]:
            with self.assertRaises(InvalidSignature):
                pub.verify(bad_sig, bad_msg)

        # X.509 ML-DSA-65 cert generation + cross-runtime OpenSSL verification
        now = datetime.datetime.now(datetime.timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pq-python.example.internal")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(pub)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=30))
            .sign(priv, None)
        )
        self.assertEqual(cert.signature_algorithm_oid.dotted_string, "2.16.840.1.101.3.4.3.18")

        with tempfile.TemporaryDirectory() as tmp:
            pub_path = os.path.join(tmp, "pub.pem")
            msg_path = os.path.join(tmp, "msg.bin")
            sig_path = os.path.join(tmp, "msg.sig")
            cert_path = os.path.join(tmp, "cert.pem")
            with open(pub_path, "wb") as f:
                f.write(pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
            with open(msg_path, "wb") as f:
                f.write(msg)
            with open(sig_path, "wb") as f:
                f.write(sig)
            with open(cert_path, "wb") as f:
                f.write(cert.public_bytes(serialization.Encoding.PEM))

            res = subprocess.run(
                ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub_path, "-rawin", "-in", msg_path, "-sigfile", sig_path],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("Signature Verified Successfully", res.stdout)

            cert_res = subprocess.run(
                ["openssl", "verify", "-CAfile", cert_path, cert_path],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn(": OK", cert_res.stdout)


if __name__ == "__main__":
    unittest.main()
