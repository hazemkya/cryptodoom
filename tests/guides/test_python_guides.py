import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mlkem


def run_example(module: str) -> dict:
    """Run the same self-contained Python blocks that readers copy from the guide."""
    guide = Path(__file__).resolve().parents[2] / "public/guides/python-cryptography-pqc.md"
    for code in re.findall(r"^```python\n(.*?)^```$", guide.read_text(), re.MULTILINE | re.DOTALL):
        namespace = {}
        exec(compile(code, str(guide), "exec"), namespace)
        if module in namespace:
            return namespace
    raise AssertionError(f"No example for {module} in {guide}")


class PythonPQCGuidesTest(unittest.TestCase):
    def test_mlkem768_tuple_order_seed_reload_and_implicit_rejection(self) -> None:
        sample = run_example("mlkem")
        self.assertEqual(sample["plaintext"], b"example")

        # Repeat with an independent recipient to catch accidental use of the demo key.
        priv = mlkem.MLKEM768PrivateKey.generate()
        seed = priv.private_bytes_raw()
        self.assertEqual(len(seed), 64)

        reloaded = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)
        pub = reloaded.public_key()
        self.assertEqual(len(pub.public_bytes_raw()), 1184)

        ct, nonce, encrypted = sample["encrypt"](pub, b"secret")
        self.assertEqual(sample["decrypt"](reloaded, ct, nonce, encrypted), b"secret")
        ss = reloaded.decapsulate(ct)
        self.assertEqual(len(ss), 32)
        self.assertEqual(len(ct), 1088)

        # FIPS 203 implicit rejection: 1-bit flip returns a different 32-byte key with no exception
        tampered = bytes([ct[0] ^ 1]) + ct[1:]
        bad_ss = reloaded.decapsulate(tampered)
        self.assertEqual(len(bad_ss), 32)
        self.assertNotEqual(bad_ss, ss)

        with self.assertRaises(InvalidTag):
            sample["decrypt"](reloaded, tampered, nonce, encrypted)
        with self.assertRaises(InvalidTag):
            sample["decrypt"](reloaded, ct, nonce, encrypted[:-1])

    def test_mldsa65_negative_gate_x509_and_openssl_interop(self) -> None:
        sample = run_example("mldsa")
        pub, msg, sig = sample["pub"], sample["message"], sample["sig"]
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

        cert = sample["cert"]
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
