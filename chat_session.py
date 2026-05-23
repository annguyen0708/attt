import os
import datetime
from typing import Dict, List, Optional, Any
import crypto_helper

class ChatSession:
    _instance = None

    @classmethod
    def get_instance(cls):
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def __init__(self):
        # RSA Cryptographic Key Objects
        self._alice_private_key = None
        self._alice_public_key = None
        self._bob_private_key = None
        self._bob_public_key = None

        # Keys represented as PEM for UI display
        self.alice_public_key_pem: str = ""
        self.alice_private_key_pem: str = ""
        self.bob_public_key_pem: str = ""
        self.bob_private_key_pem: str = ""

        # DES Key and IV (bytes)
        self.alice_des_key: Optional[bytes] = None
        self.alice_des_iv: Optional[bytes] = None
        self.bob_des_key: Optional[bytes] = None
        self.bob_des_iv: Optional[bytes] = None

        # Protocol States
        self.handshake_completed: bool = False
        self.key_exchanged: bool = False

        # Logs and History
        self.logs: List[Dict[str, str]] = []
        self.alice_messages: List[Dict[str, str]] = []
        self.bob_messages: List[Dict[str, str]] = []

        # Packet in transit in the "Network Channel"
        self.active_channel_packet: Optional[Dict[str, str]] = None
        self.last_key_exchange_packet: Optional[Dict[str, str]] = None

        self.reset()

    def reset(self):
        # Generate new RSA 2048-bit keypairs
        self._alice_private_key, self._alice_public_key = crypto_helper.generate_rsa_keypair()
        self._bob_private_key, self._bob_public_key = crypto_helper.generate_rsa_keypair()

        # Export standard PEMs
        self.alice_public_key_pem = crypto_helper.export_public_key_pem(self._alice_public_key)
        self.alice_private_key_pem = crypto_helper.export_private_key_pem(self._alice_private_key)
        self.bob_public_key_pem = crypto_helper.export_public_key_pem(self._bob_public_key)
        self.bob_private_key_pem = crypto_helper.export_private_key_pem(self._bob_private_key)

        self.alice_des_key = None
        self.alice_des_iv = None
        self.bob_des_key = None
        self.bob_des_iv = None

        self.handshake_completed = False
        self.key_exchanged = False

        self.logs.clear()
        self.alice_messages.clear()
        self.bob_messages.clear()
        self.active_channel_packet = None
        self.last_key_exchange_packet = None

        self.add_log("System", "Hệ thống đã được khởi tạo. Khóa RSA 2048-bit mới đã được tạo cho Alice và Bob.")

    def add_log(self, sender: str, message: str):
        now = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
        self.logs.append({
            "timestamp": now,
            "sender": sender,
            "message": message
        })

    # STEP 1: Handshake and Public Key Exchange
    def perform_handshake(self):
        self.add_log("Alice", "Gửi tin nhắn bắt tay: 'Hello!'")
        self.add_log("Bob", "Gửi phản hồi bắt tay: 'Ready!'")

        self.add_log("Alice", "Đã gửi Public Key RSA cho Bob.")
        self.add_log("Bob", "Đã nhận Public Key RSA từ Alice.")
        self.add_log("Bob", "Đã gửi Public Key RSA cho Alice.")
        self.add_log("Alice", "Đã nhận Public Key RSA từ Bob.")

        self.handshake_completed = True
        self.add_log("System", "Bắt tay hoàn tất. Kênh truyền dẫn Public Key đã được thiết lập.")

    # STEP 2: Session Key Exchange (using RSA OAEP & Signatures)
    def perform_key_exchange(self) -> Dict[str, str]:
        if not self.handshake_completed:
            raise ValueError("Bắt tay chưa được thực hiện. Vui lòng thực hiện Handshake trước.")

        self.add_log("Alice", "Đang tạo khóa phiên DES...")
        # Generate random 8-byte DES key and 8-byte IV
        self.alice_des_key = os.urandom(8)
        self.alice_des_iv = os.urandom(8)

        des_key_hex = self.alice_des_key.hex().upper()
        des_iv_hex = self.alice_des_iv.hex().upper()
        self.add_log("Alice", f"Đã tạo khóa DES (8 bytes): {des_key_hex} và IV: {des_iv_hex}")

        # 1. Digital Signature: Alice signs identity info using Alice's Private Key
        identity_info = "Alice-Identity-Verification-Token"
        identity_bytes = identity_info.encode('utf-8')
        signature_bytes = crypto_helper.sign_data_rsa_pkcs1(identity_bytes, self._alice_private_key)
        signature_hex = signature_bytes.hex().upper()
        self.add_log("Alice", f"Đã ký số thông tin định danh bằng Private Key RSA. Chữ ký (HEX): {signature_hex[:20]}...")

        # 2. Encryption: Encrypt DES Key + IV with Bob's RSA Public Key using OAEP SHA-256
        session_payload = self.alice_des_key + self.alice_des_iv # 16 bytes total
        encrypted_payload_bytes = crypto_helper.encrypt_rsa_oaep(session_payload, self._bob_public_key)
        encrypted_payload_hex = encrypted_payload_bytes.hex().upper()
        self.add_log("Alice", f"Đã mã hóa khóa DES + IV bằng Public Key RSA của Bob (OAEP SHA-256). Bản mã (HEX): {encrypted_payload_hex[:20]}...")

        packet = {
            "signed_info": signature_hex,
            "encrypted_des_key": encrypted_payload_hex,
            "identity_info": identity_info
        }

        self.last_key_exchange_packet = packet
        self.add_log("Alice", "Đang gửi khóa phiên DES đã mã hóa và chữ ký số sang cho Bob...")

        # Bob processes envelope
        self._process_key_exchange_at_bob(packet)

        return packet

    def _process_key_exchange_at_bob(self, packet: Dict[str, str]):
        self.add_log("Bob", "Nhận được gói tin trao đổi khóa phiên. Bắt đầu xử lý...")

        # 1. Decrypt DES Key using Bob's RSA Private Key
        try:
            encrypted_payload = bytes.fromhex(packet["encrypted_des_key"])
            decrypted_payload = crypto_helper.decrypt_rsa_oaep(encrypted_payload, self._bob_private_key)
            
            self.bob_des_key = decrypted_payload[0:8]
            self.bob_des_iv = decrypted_payload[8:16]

            self.add_log("Bob", f"Giải mã thành công bằng Private Key RSA (OAEP)! Khóa DES: {self.bob_des_key.hex().upper()}, IV: {self.bob_des_iv.hex().upper()}")
        except Exception as ex:
            self.add_log("Bob", f"LỖI GIẢI MÃ: Không thể giải mã gói tin trao đổi khóa. Chi tiết: {str(ex)}")
            raise ValueError("Giải mã RSA thất bại. Gói trao đổi khóa phiên bị lỗi hoặc không khớp.")

        # 2. Verify Alice's Identity Signature using Alice's RSA Public Key
        identity_bytes = packet["identity_info"].encode('utf-8')
        signature_bytes = bytes.fromhex(packet["signed_info"])

        is_signature_valid = crypto_helper.verify_signature_rsa_pkcs1(identity_bytes, signature_bytes, self._alice_public_key)
        if is_signature_valid:
            self.add_log("Bob", "XÁC THỰC THÀNH CÔNG: Chữ ký số định danh của Alice là chính xác! Chứng minh đúng Alice là người gửi.")
            self.key_exchanged = True
            self.add_log("System", "Trao đổi khóa phiên thành công! Kênh bảo mật DES CFB đã sẵn sàng.")
        else:
            self.add_log("Bob", "XÁC THỰC THẤT BẠI: Chữ ký số định danh không hợp lệ. Từ chối thiết lập khóa phiên!")
            raise ValueError("Chữ ký định danh không hợp lệ. Bị từ chối thiết lập!")

    # STEP 3: Alice prepares and sends secure message
    def prepare_message(self, plaintext: str):
        if not self.key_exchanged or self.alice_des_key is None or self.alice_des_iv is None:
            raise ValueError("Khóa phiên DES chưa được trao đổi thành công!")

        self.add_log("Alice", f"Bắt đầu gửi tin nhắn: '{plaintext}'")

        # 1. Encrypt plaintext using DES CFB Mode
        plaintext_bytes = plaintext.encode('utf-8')
        ciphertext_bytes = crypto_helper.encrypt_des_cfb(plaintext_bytes, self.alice_des_key, self.alice_des_iv)
        ciphertext_hex = ciphertext_bytes.hex().upper()
        self.add_log("Alice", f"Mã hóa DES (CFB Mode): '{plaintext}' -> Ciphertext (HEX): {ciphertext_hex}")

        # 2. Hash Ciphertext with SHA-256
        hash_bytes = crypto_helper.compute_sha256(ciphertext_bytes)
        hash_hex = hash_bytes.hex().upper()
        self.add_log("Alice", f"Băm SHA-256 của Ciphertext -> Hash (HEX): {hash_hex}")

        # 3. Digitally sign hash using Alice's RSA Private Key (PKCS#1)
        signature_bytes = crypto_helper.sign_data_rsa_pkcs1(hash_bytes, self._alice_private_key)
        signature_hex = signature_bytes.hex().upper()
        self.add_log("Alice", f"Ký số RSA (PKCS#1 SHA-256) lên mã Hash -> Signature (HEX): {signature_hex[:20]}...")

        # Create Packet in Network Channel
        self.active_channel_packet = {
            "cipher": ciphertext_hex,
            "hash": hash_hex,
            "sig": signature_hex,
            "original_plaintext": plaintext
        }

        self.alice_messages.append({
            "sender": "Alice",
            "content": plaintext,
            "timestamp": datetime.datetime.now().strftime("%H:%M:%S"),
            "status": "sent"
        })
        self.add_log("System", "Gói tin mã hóa đang truyền dẫn trên Kênh mạng (Network Channel). Bạn có thể kiểm tra hoặc thử can thiệp (tamper).")

    # Tamper with active packet in channel
    def tamper_packet(self, component: str):
        if self.active_channel_packet is None:
            raise ValueError("Không có gói tin nào đang trong kênh truyền dẫn!")

        comp = component.lower()
        if comp == "cipher":
            data = bytearray(bytes.fromhex(self.active_channel_packet["cipher"]))
            if len(data) > 0:
                data[0] ^= 0xFF  # Flip bits of first byte
                self.active_channel_packet["cipher"] = data.hex().upper()
                self.add_log("Attacker", "Đã can thiệp trái phép: Sửa đổi dữ liệu của Bản mã (Ciphertext) trên kênh truyền!")
        elif comp == "hash":
            data = bytearray(bytes.fromhex(self.active_channel_packet["hash"]))
            if len(data) > 0:
                data[0] ^= 0xFF  # Flip first byte of hash
                self.active_channel_packet["hash"] = data.hex().upper()
                self.add_log("Attacker", "Đã can thiệp trái phép: Sửa đổi mã băm SHA-256 trên kênh truyền!")
        elif comp == "signature":
            data = bytearray(bytes.fromhex(self.active_channel_packet["sig"]))
            if len(data) > 0:
                data[0] ^= 0xFF  # Flip first byte of signature
                self.active_channel_packet["sig"] = data.hex().upper()
                self.add_log("Attacker", "Đã can thiệp trái phép: Sửa đổi Chữ ký số RSA trên kênh truyền!")

    # STEP 4: Bob receives, verifies, and decrypts the packet
    def deliver_packet(self) -> Dict[str, Any]:
        if self.active_channel_packet is None:
            raise ValueError("Không có gói tin nào trong kênh mạng để truyền.")

        self.add_log("Bob", "Nhận được gói tin từ kênh mạng. Bắt đầu quy trình kiểm tra nghiêm ngặt...")

        packet = self.active_channel_packet
        try:
            cipher_bytes = bytes.fromhex(packet["cipher"])
            hash_bytes = bytes.fromhex(packet["hash"])
            sig_bytes = bytes.fromhex(packet["sig"])
        except Exception:
            self.add_log("Bob", "LỖI GÓI TIN: Định dạng hex của gói tin không hợp lệ. Trả về NACK.")
            self.active_channel_packet = None
            return {
                "success": False,
                "responseCode": "NACK: Lỗi định dạng dữ liệu truyền tải",
                "decryptedText": "Lỗi định dạng hex"
            }

        # 1. Verify Alice's digital signature on the Hash
        is_sig_valid = crypto_helper.verify_signature_rsa_pkcs1(hash_bytes, sig_bytes, self._alice_public_key)
        if not is_sig_valid:
            self.add_log("Bob", "XÁC THỰC THẤT BẠI: Chữ ký số trên Hash không khớp với Public Key của Alice!")
            self.add_log("Bob", "Gửi phản hồi: NACK (Lỗi chữ ký số - Tin nhắn có thể không phải từ Alice hoặc gói tin bị sửa đổi)")
            self.active_channel_packet = None
            return {
                "success": False,
                "responseCode": "NACK: Lỗi xác thực chữ ký số (Chữ ký không khớp)",
                "decryptedText": "Signature Verification Failed"
            }
        self.add_log("Bob", "1. Xác thực chữ ký số thành công: Chứng minh tin nhắn do chính Alice gửi và Hash nguyên bản.")

        # 2. Verify Integrity: Bob computes hash of ciphertext and compares with received hash
        computed_hash_bytes = crypto_helper.compute_sha256(cipher_bytes)
        computed_hash_hex = computed_hash_bytes.hex().upper()

        is_hash_match = computed_hash_hex == packet["hash"]
        if not is_hash_match:
            self.add_log("Bob", f"KIỂM TRA TOÀN VẸN THẤT BẠI: Mã băm SHA-256 thực tế ({computed_hash_hex}) khác với mã băm nhận được ({packet['hash']})!")
            self.add_log("Bob", "Gửi phản hồi: NACK (Lỗi tính toàn vẹn - Dữ liệu Ciphertext đã bị thay đổi trên đường truyền)")
            self.active_channel_packet = None
            return {
                "success": False,
                "responseCode": "NACK: Lỗi toàn vẹn dữ liệu (Bản mã đã bị sửa đổi)",
                "decryptedText": "Integrity Verification Failed"
            }
        self.add_log("Bob", f"2. Kiểm tra tính toàn vẹn thành công: Mã băm SHA-256 trùng khớp ({computed_hash_hex[:12]}...).")

        # 3. Decrypt ciphertext using DES CFB session key
        try:
            if self.bob_des_key is None or self.bob_des_iv is None:
                raise ValueError("Bob chưa có khóa phiên DES!")

            decrypted_bytes = crypto_helper.decrypt_des_cfb(cipher_bytes, self.bob_des_key, self.bob_des_iv)
            decrypted_plaintext = decrypted_bytes.decode('utf-8')

            self.add_log("Bob", f"3. Giải mã DES CFB thành công! Bản rõ nhận được: '{decrypted_plaintext}'")
            self.add_log("Bob", "Gửi phản hồi: ACK (Xác nhận nhận tin nhắn an toàn thành công)")

            self.bob_messages.append({
                "sender": "Bob",
                "content": decrypted_plaintext,
                "timestamp": datetime.datetime.now().strftime("%H:%M:%S"),
                "status": "received"
            })
            self.active_channel_packet = None
            return {
                "success": True,
                "responseCode": "ACK: Nhận tin nhắn thành công",
                "decryptedText": decrypted_plaintext
            }
        except Exception as ex:
            self.add_log("Bob", f"LỖI GIẢI MÃ DES: Giải mã thất bại. Chi tiết: {str(ex)}")
            self.add_log("Bob", "Gửi phản hồi: NACK (Lỗi giải mã DES - Có thể khóa giải mã sai)")
            self.active_channel_packet = None
            return {
                "success": False,
                "responseCode": "NACK: Lỗi giải mã DES (Không thể đọc dữ liệu)",
                "decryptedText": "Decryption Failed"
            }
