import io
import os
import unittest

from app import app
from crypto_core import RSAFileError, decrypt_file, encrypt_file, generate_keys


class TestCryptoApp(unittest.TestCase):
    def setUp(self):
        self.priv, self.pub = generate_keys(2048, password="rahasia")
        self.client = app.test_client()

    def test_encrypt_decrypt_roundtrip(self):
        sample = b"Data uji kriptografi hibrida RSA-OAEP + AES-256-GCM"
        encrypted = encrypt_file(sample, self.pub, "dokumen.txt")
        decrypted, name = decrypt_file(encrypted, self.priv, password="rahasia")
        self.assertEqual(decrypted, sample)
        self.assertEqual(name, "dokumen.txt")

    def test_wrong_password_raises(self):
        encrypted = encrypt_file(b"halo", self.pub, "a.txt")
        with self.assertRaises(RSAFileError):
            decrypt_file(encrypted, self.priv, password="salah")

    def test_corrupted_ciphertext_raises(self):
        encrypted = bytearray(encrypt_file(b"isi file penting", self.pub, "b.bin"))
        encrypted[-1] ^= 0xFF
        with self.assertRaises(RSAFileError):
            decrypt_file(bytes(encrypted), self.priv, password="rahasia")

    def test_batch_encrypt_endpoint(self):
        files = [
            (io.BytesIO(os.urandom(1024 * (i + 1))), f"sample_{i+1}.bin")
            for i in range(10)
        ]
        resp = self.client.post(
            "/encrypt-batch",
            data={"files": files, "pub": (io.BytesIO(self.pub), "public_key.pem")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 200)
        payload = resp.get_json()
        self.assertEqual(payload["summary"]["count"], 10)

        dl = self.client.get(f"/download-batch/{payload['batch_id']}")
        self.assertEqual(dl.status_code, 200)


if __name__ == "__main__":
    unittest.main()

