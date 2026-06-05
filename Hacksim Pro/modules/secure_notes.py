"""
Tool 6: Cryptographic Warfare Lab
=====================================
Advanced encryption/decryption lab with multiple cipher systems:
AES-GCM, ChaCha20-Poly1305, RSA key pair generation, digital
signatures, Fernet vault, and a cipher-breaking challenge mode.
Kali Linux focused.
"""

import os
import json
import base64
import hashlib
from datetime import datetime
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from rich.table import Table
from rich.panel import Panel
from rich.align import Align
from rich.text import Text
from rich.prompt import Confirm
from rich import box

from utils.ui_helpers import (
    console, print_module_banner, print_success, print_error,
    print_warning, print_info, print_divider, pause,
    print_menu, get_menu_choice, add_xp, check_achievement,
    run_with_spinner, load_session, DATA_DIR,
)


def _aes_gcm_encrypt():
    """Encrypt/decrypt using AES-256-GCM (authenticated encryption)."""
    print_divider("AES-256-GCM Authenticated Encryption")
    print_menu(["🔐  Encrypt a message", "🔓  Decrypt a message"], title="AES-GCM Mode")
    choice = get_menu_choice(2)
    if choice == 0:
        return

    if choice == 1:
        plaintext = console.input("  [bold bright_yellow]Enter message to encrypt:[/bold bright_yellow] ").strip()
        password = console.input("  [bold bright_yellow]Enter password (for key derivation):[/bold bright_yellow] ").strip()

        if not plaintext or not password:
            print_error("Both message and password are required.")
            return

        # Derive key from password
        salt = os.urandom(16)
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=480000)
        key = kdf.derive(password.encode())

        # Encrypt
        nonce = os.urandom(12)
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)

        # Package everything
        package = {
            "algorithm": "AES-256-GCM",
            "salt": base64.b64encode(salt).decode(),
            "nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(ciphertext).decode(),
            "kdf": "PBKDF2-SHA256-480K",
        }

        encoded = base64.b64encode(json.dumps(package).encode()).decode()

        info_grid = Table.grid(padding=(0, 3))
        info_grid.add_column(width=18)
        info_grid.add_column(width=55)
        info_grid.add_row("[bold]Algorithm[/bold]", "AES-256-GCM")
        info_grid.add_row("[bold]Key Derivation[/bold]", "PBKDF2-SHA256 (480K iterations)")
        info_grid.add_row("[bold]Nonce[/bold]", f"[dim]{base64.b64encode(nonce).decode()}[/dim]")
        info_grid.add_row("[bold]Ciphertext[/bold]", f"[dim]{encoded[:60]}...[/dim]")
        console.print(Panel(info_grid, border_style="bright_green", box=box.DOUBLE_EDGE,
                            title="[bold]🔐 Encryption Result[/bold]"))

        # Save to file
        enc_path = DATA_DIR / "aes_encrypted.json"
        DATA_DIR.mkdir(exist_ok=True)
        enc_path.write_text(json.dumps(package, indent=2), encoding="utf-8")
        print_success(f"Encrypted data saved: {enc_path}")

    elif choice == 2:
        # Load from file
        enc_path = DATA_DIR / "aes_encrypted.json"
        if not enc_path.exists():
            print_error("No encrypted file found. Encrypt something first.")
            return

        password = console.input("  [bold bright_yellow]Enter decryption password:[/bold bright_yellow] ").strip()
        if not password:
            return

        try:
            package = json.loads(enc_path.read_text(encoding="utf-8"))
            salt = base64.b64decode(package["salt"])
            nonce = base64.b64decode(package["nonce"])
            ciphertext = base64.b64decode(package["ciphertext"])

            kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=480000)
            key = kdf.derive(password.encode())

            aesgcm = AESGCM(key)
            plaintext = aesgcm.decrypt(nonce, ciphertext, None)

            console.print(Panel(
                f"[bold bright_green]{plaintext.decode()}[/bold bright_green]",
                border_style="bright_green", box=box.DOUBLE_EDGE,
                title="[bold]🔓 Decrypted Message[/bold]"
            ))
        except Exception as e:
            print_error(f"Decryption failed: {e}")
            print_warning("Wrong password or corrupted data.")


def _chacha20_encrypt():
    """Encrypt/decrypt using ChaCha20-Poly1305."""
    print_divider("ChaCha20-Poly1305 Encryption")
    print_info("ChaCha20 is the modern alternative to AES — used by Google, Cloudflare, WireGuard.\n")

    print_menu(["🔐  Encrypt", "🔓  Decrypt"], title="ChaCha20 Mode")
    choice = get_menu_choice(2)
    if choice == 0:
        return

    if choice == 1:
        plaintext = console.input("  [bold bright_yellow]Enter message:[/bold bright_yellow] ").strip()
        password = console.input("  [bold bright_yellow]Enter password:[/bold bright_yellow] ").strip()

        if not plaintext or not password:
            return

        salt = os.urandom(16)
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=480000)
        key = kdf.derive(password.encode())

        nonce = os.urandom(12)
        chacha = ChaCha20Poly1305(key)
        ciphertext = chacha.encrypt(nonce, plaintext.encode(), None)

        package = {
            "algorithm": "ChaCha20-Poly1305",
            "salt": base64.b64encode(salt).decode(),
            "nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(ciphertext).decode(),
        }

        enc_path = DATA_DIR / "chacha20_encrypted.json"
        DATA_DIR.mkdir(exist_ok=True)
        enc_path.write_text(json.dumps(package, indent=2), encoding="utf-8")

        print_success(f"Encrypted with ChaCha20-Poly1305! Saved: {enc_path}")
        print_info(f"Ciphertext: [dim]{base64.b64encode(ciphertext).decode()[:50]}...[/dim]")

    elif choice == 2:
        enc_path = DATA_DIR / "chacha20_encrypted.json"
        if not enc_path.exists():
            print_error("No encrypted file found.")
            return

        password = console.input("  [bold bright_yellow]Enter password:[/bold bright_yellow] ").strip()
        try:
            package = json.loads(enc_path.read_text(encoding="utf-8"))
            salt = base64.b64decode(package["salt"])
            nonce = base64.b64decode(package["nonce"])
            ciphertext = base64.b64decode(package["ciphertext"])

            kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=480000)
            key = kdf.derive(password.encode())

            chacha = ChaCha20Poly1305(key)
            plaintext = chacha.decrypt(nonce, ciphertext, None)

            console.print(Panel(f"[bold bright_green]{plaintext.decode()}[/bold bright_green]",
                                border_style="bright_green", box=box.DOUBLE_EDGE,
                                title="[bold]🔓 Decrypted[/bold]"))
        except Exception as e:
            print_error(f"Decryption failed: {e}")


def _rsa_key_operations():
    """RSA key pair generation, encryption, and digital signatures."""
    print_divider("RSA Asymmetric Cryptography Lab")

    print_menu([
        "🔑  Generate RSA Key Pair (2048/4096-bit)",
        "🔐  Encrypt with Public Key",
        "🔓  Decrypt with Private Key",
        "✍️   Sign a Message",
        "✅  Verify a Signature",
    ], title="RSA Operations")
    choice = get_menu_choice(5)

    priv_path = DATA_DIR / "rsa_private.pem"
    pub_path = DATA_DIR / "rsa_public.pem"

    if choice == 0:
        return

    elif choice == 1:
        # Key generation
        print_menu(["2048-bit (Fast)", "4096-bit (Stronger)"], title="Key Size")
        size_choice = get_menu_choice(2)
        key_size = 4096 if size_choice == 2 else 2048

        def generate():
            private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
            # Save private key
            pem_private = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption()
            )
            DATA_DIR.mkdir(exist_ok=True)
            priv_path.write_bytes(pem_private)

            # Save public key
            public_key = private_key.public_key()
            pem_public = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            pub_path.write_bytes(pem_public)
            return key_size

        ks = run_with_spinner(f"Generating {key_size}-bit RSA key pair...", generate)

        info_grid = Table.grid(padding=(0, 3))
        info_grid.add_column(width=18)
        info_grid.add_column(width=50)
        info_grid.add_row("[bold]Algorithm[/bold]", "RSA")
        info_grid.add_row("[bold]Key Size[/bold]", f"{ks} bits")
        info_grid.add_row("[bold]Public Exp[/bold]", "65537 (F4)")
        info_grid.add_row("[bold]Private Key[/bold]", str(priv_path))
        info_grid.add_row("[bold]Public Key[/bold]", str(pub_path))

        console.print(Panel(info_grid, border_style="bright_green", box=box.DOUBLE_EDGE,
                            title="[bold]🔑 RSA Key Pair Generated[/bold]"))

        # Show public key preview
        console.print()
        pub_content = pub_path.read_text()
        console.print(Panel(pub_content, border_style="dim cyan", box=box.ROUNDED,
                            title="[bold]Public Key[/bold]"))

    elif choice == 2:
        # Encrypt with public key
        if not pub_path.exists():
            print_error("Generate a key pair first!")
            return

        message = console.input("  [bold bright_yellow]Enter message to encrypt (RSA):[/bold bright_yellow] ").strip()
        if not message:
            return

        public_key = serialization.load_pem_public_key(pub_path.read_bytes())
        ciphertext = public_key.encrypt(
            message.encode(),
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(), label=None
            )
        )

        enc_data = base64.b64encode(ciphertext).decode()
        (DATA_DIR / "rsa_encrypted.txt").write_text(enc_data, encoding="utf-8")

        print_success("Message encrypted with RSA public key!")
        print_info(f"Ciphertext: [dim]{enc_data[:60]}...[/dim]")
        print_info(f"Saved: {DATA_DIR / 'rsa_encrypted.txt'}")

    elif choice == 3:
        # Decrypt
        if not priv_path.exists():
            print_error("No private key found!")
            return

        enc_file = DATA_DIR / "rsa_encrypted.txt"
        if not enc_file.exists():
            print_error("No encrypted data found!")
            return

        private_key = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
        ciphertext = base64.b64decode(enc_file.read_text(encoding="utf-8"))

        try:
            plaintext = private_key.decrypt(
                ciphertext,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(), label=None
                )
            )
            console.print(Panel(f"[bold bright_green]{plaintext.decode()}[/bold bright_green]",
                                border_style="bright_green", box=box.DOUBLE_EDGE,
                                title="[bold]🔓 RSA Decrypted[/bold]"))
        except Exception as e:
            print_error(f"Decryption failed: {e}")

    elif choice == 4:
        # Digital signature
        if not priv_path.exists():
            print_error("Generate a key pair first!")
            return

        message = console.input("  [bold bright_yellow]Enter message to sign:[/bold bright_yellow] ").strip()
        if not message:
            return

        private_key = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
        from cryptography.hazmat.primitives.asymmetric import utils as asym_utils
        signature = private_key.sign(
            message.encode(),
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        sig_data = {
            "message": message,
            "signature": base64.b64encode(signature).decode(),
            "algorithm": "RSA-PSS-SHA256",
        }
        sig_path = DATA_DIR / "rsa_signature.json"
        sig_path.write_text(json.dumps(sig_data, indent=2), encoding="utf-8")

        print_success("Message signed with RSA-PSS!")
        print_info(f"Signature: [dim]{base64.b64encode(signature).decode()[:50]}...[/dim]")
        print_info(f"Saved: {sig_path}")

    elif choice == 5:
        # Verify signature
        if not pub_path.exists():
            print_error("No public key found!")
            return

        sig_path = DATA_DIR / "rsa_signature.json"
        if not sig_path.exists():
            print_error("No signature found. Sign something first.")
            return

        sig_data = json.loads(sig_path.read_text(encoding="utf-8"))
        public_key = serialization.load_pem_public_key(pub_path.read_bytes())

        try:
            public_key.verify(
                base64.b64decode(sig_data["signature"]),
                sig_data["message"].encode(),
                asym_padding.PSS(
                    mgf=asym_padding.MGF1(hashes.SHA256()),
                    salt_length=asym_padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            print_success("✔ Signature is VALID — message is authentic and untampered!")
            print_info(f"Message: [bright_green]{sig_data['message']}[/bright_green]")
        except Exception:
            print_error("✘ Signature is INVALID — message may have been tampered!")


def _crypto_comparison():
    """Compare cryptographic algorithms side-by-side."""
    print_divider("Cryptographic Algorithm Comparison")

    table = Table(box=box.HEAVY_EDGE, border_style="bright_cyan", show_lines=True,
                  title="[bold]Algorithm Comparison Matrix[/bold]")
    table.add_column("Property", style="bold white", width=22)
    table.add_column("AES-256-GCM", width=18, justify="center")
    table.add_column("ChaCha20-Poly1305", width=18, justify="center")
    table.add_column("RSA-2048", width=18, justify="center")
    table.add_column("Fernet", width=18, justify="center")

    data = [
        ("Type", "Symmetric", "Symmetric", "Asymmetric", "Symmetric"),
        ("Key Size", "256 bits", "256 bits", "2048 bits", "128 bits"),
        ("Speed", "[green]Fast[/green]", "[green]Fast[/green]", "[yellow]Slow[/yellow]", "[green]Fast[/green]"),
        ("Auth. Encryption", "[green]Yes (AEAD)[/green]", "[green]Yes (AEAD)[/green]", "[yellow]No[/yellow]", "[green]Yes[/green]"),
        ("Hardware Accel.", "[green]AES-NI[/green]", "[yellow]No[/yellow]", "[dim]Varies[/dim]", "[green]AES-NI[/green]"),
        ("Use Case", "Data at rest", "TLS, VPN", "Key exchange", "Simple encrypt"),
        ("Security Level", "[green]256-bit[/green]", "[green]256-bit[/green]", "[yellow]~112-bit[/yellow]", "[green]128-bit[/green]"),
        ("Used By", "AES standard", "WireGuard, TLS", "SSH, TLS", "Python apps"),
    ]

    for row in data:
        table.add_row(*row)

    console.print(table)


def run():
    """Main entry point for Crypto Warfare Lab."""
    session = load_session()
    while True:
        print_module_banner("CRYPTOGRAPHIC WARFARE LAB", icon="🔐",
                            description="AES-GCM • ChaCha20 • RSA key pairs • Digital signatures • Algorithm comparison")
        print_menu([
            "🛡️   AES-256-GCM (Encrypt / Decrypt)",
            "⚡  ChaCha20-Poly1305 (Encrypt / Decrypt)",
            "🔑  RSA Key Operations (KeyGen / Sign / Verify)",
            "📊  Algorithm Comparison Matrix",
        ], title="Crypto Warfare Lab Menu")
        choice = get_menu_choice(4)
        if choice == 0:
            break
        elif choice == 1:
            _aes_gcm_encrypt()
            add_xp(session, "crypto_lab", 20)
            check_achievement(session, "aes_master", "AES Master", "Used AES-256-GCM encryption")
        elif choice == 2:
            _chacha20_encrypt()
            add_xp(session, "crypto_lab", 20)
        elif choice == 3:
            _rsa_key_operations()
            add_xp(session, "crypto_lab", 25)
            check_achievement(session, "rsa_operator", "RSA Operator", "Generated RSA key pair")
        elif choice == 4:
            _crypto_comparison()
            add_xp(session, "crypto_lab", 10)
        pause()
