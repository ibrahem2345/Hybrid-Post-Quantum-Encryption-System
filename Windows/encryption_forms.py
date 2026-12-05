import os
from functools import partial
from tkinter import ttk, filedialog
import tkinter as tk
import CONFIG as C


##Global Vars


def aes_form(parent, encrypt_callback):
    style = ttk.Style()
    style.configure("TLabelframe.Label", font=C.MED_FONT)
    style.configure("Big.TButton", font=C.SMA_FONT, padding=15)

    plaintext_label = ttk.LabelFrame(parent, text="Enter Plaintext")
    plaintext_label.pack(anchor="w", pady=5, fill='x')
    plaintext_entry = tk.Text(plaintext_label, height=6, wrap="word", font=C.BIG_FONT)
    plaintext_entry.pack(fill="x", padx=5, pady=5)

    key_label = ttk.LabelFrame(parent, text="Enter Key (16 bytes)")
    key_label.pack(anchor="w", pady=5, fill='x')
    key_entry = ttk.Entry(key_label, font=C.BIG_FONT)
    key_entry.pack(fill="x", padx=5, pady=5)

    iv_label = ttk.LabelFrame(parent, text="Enter IV (16 bytes)")
    iv_label.pack(anchor="w", pady=5, fill='x')
    iv_entry = ttk.Entry(iv_label, font=C.BIG_FONT)
    iv_entry.pack(fill="x", padx=5, pady=5)

    # Submit button
    submit_btn = ttk.Button(parent, text="Encrypt", style="Big.TButton",
                            command=partial(encrypt_callback, plaintext_entry, key_entry, iv_entry), )
    submit_btn.pack(pady=30)

    return {"key": key_entry, "iv": iv_entry, "plaintext": plaintext_entry}


def aes_form_file(parent, encrypt_callback):
    file_path_var = tk.StringVar()

    def select_file():
        file_path = filedialog.askopenfilename(
            title="Select a file",
            filetypes=[("All files", "*.*")],
            parent=parent,
            initialdir=os.getcwd()
        )
        if file_path:
            file_path_var.set(file_path)

    style = ttk.Style()
    style.configure("TLabelframe.Label", font=C.MED_FONT)
    style.configure("Big.TButton", font=C.SMA_FONT, padding=15)

    plaintext_label = ttk.LabelFrame(parent, text="Add File")
    plaintext_label.pack(anchor="w", pady=5, fill='x')

    select_button = ttk.Button(plaintext_label, text="Select File", command=select_file)
    select_button.pack(side=tk.LEFT, padx=5)
    file_entry = ttk.Entry(plaintext_label, textvariable=file_path_var, width=50, font=C.MED_FONT)
    file_entry.pack(fill="x", padx=5, pady=5)

    key_label = ttk.LabelFrame(parent, text="Enter Key (16 bytes)")
    key_label.pack(anchor="w", pady=5, fill='x')
    key_entry = ttk.Entry(key_label, font=C.BIG_FONT)
    key_entry.pack(fill="x", padx=5, pady=5)

    iv_label = ttk.LabelFrame(parent, text="Enter IV (16 bytes)")
    iv_label.pack(anchor="w", pady=5, fill='x')
    iv_entry = ttk.Entry(iv_label, font=C.BIG_FONT)
    iv_entry.pack(fill="x", padx=5, pady=5)

    # Submit button
    submit_btn = ttk.Button(parent, text="Encrypt", style="Big.TButton",
                            command=partial(encrypt_callback, file_path_var, key_entry, iv_entry), )
    submit_btn.pack(pady=30)

    return {"key": key_entry, "iv": iv_entry, "plaintext": file_path_var}


def _file_picker(parent, title, variable):
    """A labelled entry with a "Select File" button that fills variable."""
    def select_file():
        file_path = filedialog.askopenfilename(
            title="Select a file",
            filetypes=[("All files", "*.*")],
            parent=parent,
            initialdir=os.getcwd()
        )
        if file_path:
            variable.set(file_path)

    frame = ttk.LabelFrame(parent, text=title)
    frame.pack(anchor="w", pady=5, fill='x')
    ttk.Button(frame, text="Select File", command=select_file).pack(side=tk.RIGHT, padx=5)
    ttk.Entry(frame, textvariable=variable, width=50, font=C.MED_FONT).pack(fill="x", padx=5, pady=5)


def _note(parent, text):
    ttk.Label(parent, text=text, font=C.SMA_FONT, wraplength=760, justify="left").pack(anchor="w", pady=5)


def aes_hybrid_encryption(parent, encrypt_callback):
    """RSA-OAEP key wrap + RSA-PSS signature + AES-256-GCM.

    v1.0 asked for an AES key and an IV here. Both are now generated inside the
    pipeline (a fresh 256-bit key and a fresh 96-bit GCM nonce for every file),
    so a key or nonce can no longer be reused by mistake.
    """
    file_path_var = tk.StringVar()
    public_key_var = tk.StringVar()
    private_key_var = tk.StringVar()

    style = ttk.Style()
    style.configure("TLabelframe.Label", font=C.MED_FONT)
    style.configure("Big.TButton", font=C.SMA_FONT, padding=15)

    _file_picker(parent, "Add File", file_path_var)
    _file_picker(parent, "Add public_key.pem from the receiver", public_key_var)
    _file_picker(parent, "Add your private_key.pem (signs the file)", private_key_var)
    _note(parent, "The AES-256 key and the GCM nonce are generated for every file.")

    submit_btn = ttk.Button(parent, text="Encrypt", style="Big.TButton",
                            command=partial(encrypt_callback, public_key_var, private_key_var, file_path_var), )
    submit_btn.pack(pady=30)

    return {"plaintext": file_path_var, "publickey": public_key_var, "privatekey": private_key_var}


def _kem_encryption(parent, encrypt_callback, key_label, note):
    file_path_var = tk.StringVar()
    public_key_var = tk.StringVar()

    style = ttk.Style()
    style.configure("TLabelframe.Label", font=C.MED_FONT)
    style.configure("Big.TButton", font=C.SMA_FONT, padding=15)

    _file_picker(parent, "Add File", file_path_var)
    _file_picker(parent, key_label, public_key_var)
    _note(parent, note)

    submit_btn = ttk.Button(parent, text="Encrypt", style="Big.TButton",
                            command=partial(encrypt_callback, public_key_var, file_path_var), )
    submit_btn.pack(pady=30)

    return {"plaintext": file_path_var, "publickey": public_key_var}


def aes_kyber_encryption(parent, encrypt_callback):
    """ML-KEM-1024 + AES-256-GCM (v1.0: Kyber-style KEM + AES-256-CBC with a user IV)."""
    return _kem_encryption(parent, encrypt_callback,
                           "Add ml_kem_1024_public.key from the receiver",
                           "Post-quantum only. The file key is derived from the ML-KEM shared secret.")


def hybrid_kem_encryption(parent, encrypt_callback):
    """X25519 + ML-KEM-768 (X-Wing) + AES-256-GCM."""
    return _kem_encryption(parent, encrypt_callback,
                           "Add hybrid_public.key from the receiver",
                           "Recommended: secure as long as either X25519 or ML-KEM-768 is unbroken.")


# FORM_MAPPINGS stores (form function, name of the encryption function)
FORM_MAPPINGS = {
    "AES CBC": (aes_form, "aes_encrypt"),
    "AES CBC FILE": (aes_form_file, "process_and_save"),
    "RSA-OAEP + AES-GCM (signed)": (aes_hybrid_encryption, "hybrid_encrypt_file"),
    "ML-KEM-1024 + AES-GCM": (aes_kyber_encryption, "kyber_aes_encrypt_file"),
    "X25519 + ML-KEM-768 + AES-GCM (hybrid)": (hybrid_kem_encryption, "xwing_encrypt_file"),
}
