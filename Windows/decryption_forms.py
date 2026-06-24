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
def aes_hybrid_decryption(parent, encrypt_callback):
    file_path_var = tk.StringVar()
    private_key_var = tk.StringVar()
    public_key_var = tk.StringVar()

    def select_file(x):
        file_path = filedialog.askopenfilename(
            title="Select a file",
            filetypes=[("All files", "*.*")],
            parent=parent,
            initialdir=os.getcwd()
        )
        if file_path:
            x.set(file_path)

    def generate_random(y):
        y.set(os.urandom(16).hex())

    style = ttk.Style()
    style.configure("TLabelframe.Label", font=C.MED_FONT)
    style.configure("Big.TButton", font=C.SMA_FONT, padding=15)

    plaintext_label = ttk.LabelFrame(parent, text="Add File")
    plaintext_label.pack(anchor="w", pady=5, fill='x')

    select_button = ttk.Button(plaintext_label, text="Select File", command=lambda: select_file(file_path_var))
    select_button.pack(side=tk.RIGHT, padx=5)
    file_entry = ttk.Entry(plaintext_label, textvariable=file_path_var, width=50, font=C.MED_FONT)
    file_entry.pack(fill="x", padx=5, pady=5)

    private_key_label = ttk.LabelFrame(parent, text="Add private_key.pem")
    private_key_label.pack(anchor="w", pady=5, fill='x')

    select_public_button = ttk.Button(private_key_label, text="Select File", command=lambda: select_file(private_key_var))
    select_public_button.pack(side=tk.RIGHT, padx=5)
    file_entry = ttk.Entry(private_key_label, textvariable=private_key_var, width=50, font=C.MED_FONT)
    file_entry.pack(fill="x", padx=5, pady=5)

    public_key_label = ttk.LabelFrame(parent, text="Add the sender public_key.pem")
    public_key_label.pack(anchor="w", pady=5, fill='x')

    select_public_button = ttk.Button(public_key_label, text="Select File", command=lambda: select_file(public_key_var))
    select_public_button.pack(side=tk.RIGHT, padx=5)
    file_entry = ttk.Entry(public_key_label, textvariable=public_key_var, width=50, font=C.MED_FONT)
    file_entry.pack(fill="x", padx=5, pady=5)


    # Submit button
    submit_btn = ttk.Button(parent, text="Decrypt", style="Big.TButton",
                            command=partial(encrypt_callback, private_key_var,public_key_var,file_path_var), )
    submit_btn.pack(pady=30)

    return {"plaintext": file_path_var,"privatekey" : private_key_var}

def aes_kyber_decryption(parent, encrypt_callback):
    file_path_var = tk.StringVar()
    private_key_var = tk.StringVar()


    def select_file(x):
        file_path = filedialog.askopenfilename(
            title="Select a file",
            filetypes=[("All files", "*.*")],
            parent=parent,
            initialdir=os.getcwd()
        )
        if file_path:
            x.set(file_path)

    def generate_random(y):
        y.set(os.urandom(16).hex())

    style = ttk.Style()
    style.configure("TLabelframe.Label", font=C.MED_FONT)
    style.configure("Big.TButton", font=C.SMA_FONT, padding=15)

    plaintext_label = ttk.LabelFrame(parent, text="Add File")
    plaintext_label.pack(anchor="w", pady=5, fill='x')

    select_button = ttk.Button(plaintext_label, text="Select File", command=lambda: select_file(file_path_var))
    select_button.pack(side=tk.RIGHT, padx=5)
    file_entry = ttk.Entry(plaintext_label, textvariable=file_path_var, width=50, font=C.MED_FONT)
    file_entry.pack(fill="x", padx=5, pady=5)

    private_key_label = ttk.LabelFrame(parent, text="Add Your kyber_private.key")
    private_key_label.pack(anchor="w", pady=5, fill='x')

    select_public_button = ttk.Button(private_key_label, text="Select File", command=lambda: select_file(private_key_var))
    select_public_button.pack(side=tk.RIGHT, padx=5)
    file_entry = ttk.Entry(private_key_label, textvariable=private_key_var, width=50, font=C.MED_FONT)
    file_entry.pack(fill="x", padx=5, pady=5)




    # Submit button
    submit_btn = ttk.Button(parent, text="Decrypt", style="Big.TButton",
                            command=partial(encrypt_callback, private_key_var,file_path_var), )
    submit_btn.pack(pady=30)

    return {"plaintext": file_path_var,"privatekey" : private_key_var}


FORM_MAPPINGS = {
    "AES CBC": (aes_decrypt_form, "aes_decrypt"),
    "AES CBC FILE": (aes_form_file, "process_and_restore"),
    "AES CBC HYBRID" : (aes_hybrid_decryption , "decrypt_hybrid_file"),
    "AES CBC KYBER" : (aes_kyber_decryption,"kyber_aes_decrypt_file")

}
