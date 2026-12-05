import os
from functools import partial
from tkinter import ttk, filedialog
import tkinter as tk
import CONFIG as C


def aes_decrypt_form(parent, encrypt_callback):
    style = ttk.Style()
    style.configure("TLabelframe.Label", font=C.MED_FONT)
    style.configure("Big.TButton", font=C.SMA_FONT, padding=15)

    plaintext_label = ttk.LabelFrame(parent, text="Enter Plaintext")
    plaintext_label.pack(anchor="w", pady=5, fill='x')
    ciphertext_entry = tk.Text(plaintext_label, height=6, wrap="word", font=C.BIG_FONT)
    ciphertext_entry.pack(fill="x", padx=5, pady=5)

    key_label = ttk.LabelFrame(parent, text="Enter Key (16 bytes)")
    key_label.pack(anchor="w", pady=5, fill='x')
    key_entry = ttk.Entry(key_label, font=C.BIG_FONT)
    key_entry.pack(fill="x", padx=5, pady=5)

    iv_label = ttk.LabelFrame(parent, text="Enter IV (16 bytes)")
    iv_label.pack(anchor="w", pady=5, fill='x')
    iv_entry = ttk.Entry(iv_label, font=C.BIG_FONT)
    iv_entry.pack(fill="x", padx=5, pady=5)

    # Submit button
    submit_btn = ttk.Button(parent, style="Big.TButton", text="Decrypt",
                            command=partial(encrypt_callback, ciphertext_entry, key_entry, iv_entry))
    submit_btn.pack(pady=10)

    return {"key": key_entry, "iv": iv_entry, "plaintext": ciphertext_entry}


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


    plaintext_label = ttk.LabelFrame(parent, text="Add Decrypted File")
    plaintext_label.pack(anchor="w", pady=5, fill='x')

    select_button = ttk.Button(plaintext_label, text="Select File", command=select_file)
    select_button.pack(side=tk.LEFT, padx=5,pady=10)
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
    submit_btn = ttk.Button(parent, text="Decrypt", style="Big.TButton",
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


def aes_hybrid_decryption(parent, encrypt_callback):
    """RSA-OAEP + AES-256-GCM, then verification of the sender's RSA-PSS signature."""
    file_path_var = tk.StringVar()
    private_key_var = tk.StringVar()
    public_key_var = tk.StringVar()

    style = ttk.Style()
    style.configure("TLabelframe.Label", font=C.MED_FONT)
    style.configure("Big.TButton", font=C.SMA_FONT, padding=15)

    _file_picker(parent, "Add the .enc file", file_path_var)
    _file_picker(parent, "Add your private_key.pem", private_key_var)
    _file_picker(parent, "Add the sender public_key.pem", public_key_var)

    submit_btn = ttk.Button(parent, text="Decrypt", style="Big.TButton",
                            command=partial(encrypt_callback, private_key_var, public_key_var, file_path_var), )
    submit_btn.pack(pady=30)

    return {"plaintext": file_path_var, "privatekey": private_key_var}


def _kem_decryption(parent, encrypt_callback, key_label):
    file_path_var = tk.StringVar()
    private_key_var = tk.StringVar()

    style = ttk.Style()
    style.configure("TLabelframe.Label", font=C.MED_FONT)
    style.configure("Big.TButton", font=C.SMA_FONT, padding=15)

    _file_picker(parent, "Add the .enc file", file_path_var)
    _file_picker(parent, key_label, private_key_var)

    submit_btn = ttk.Button(parent, text="Decrypt", style="Big.TButton",
                            command=partial(encrypt_callback, private_key_var, file_path_var), )
    submit_btn.pack(pady=30)

    return {"plaintext": file_path_var, "privatekey": private_key_var}


def aes_kyber_decryption(parent, encrypt_callback):
    return _kem_decryption(parent, encrypt_callback, "Add your ml_kem_1024_private.key")


def hybrid_kem_decryption(parent, encrypt_callback):
    return _kem_decryption(parent, encrypt_callback, "Add your hybrid_private.key")


FORM_MAPPINGS = {
    "AES CBC": (aes_decrypt_form, "aes_decrypt"),
    "AES CBC FILE": (aes_form_file, "process_and_restore"),
    "RSA-OAEP + AES-GCM (signed)": (aes_hybrid_decryption, "decrypt_hybrid_file"),
    "ML-KEM-1024 + AES-GCM": (aes_kyber_decryption, "kyber_aes_decrypt_file"),
    "X25519 + ML-KEM-768 + AES-GCM (hybrid)": (hybrid_kem_decryption, "xwing_decrypt_file"),
}
