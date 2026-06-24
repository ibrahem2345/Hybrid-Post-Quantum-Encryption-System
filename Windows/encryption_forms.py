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


def aes_hybrid_encryption(parent, encrypt_callback):
    file_path_var = tk.StringVar()
    key_value = tk.StringVar()
    iv_value = tk.StringVar()
    public_key_var = tk.StringVar()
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

    public_key_label = ttk.LabelFrame(parent, text="Add public_key.pem from the receiver")
    public_key_label.pack(anchor="w", pady=5, fill='x')

    select_public_button = ttk.Button(public_key_label, text="Select File", command=lambda: select_file(public_key_var))
    select_public_button.pack(side=tk.RIGHT, padx=5)
    file_entry = ttk.Entry(public_key_label, textvariable=public_key_var, width=50, font=C.MED_FONT)
    file_entry.pack(fill="x", padx=5, pady=5)


    public_key_label = ttk.LabelFrame(parent, text="Add your private_key.pem")
    public_key_label.pack(anchor="w", pady=5, fill='x')

    select_public_button = ttk.Button(public_key_label, text="Select File", command=lambda: select_file(private_key_var))
    select_public_button.pack(side=tk.RIGHT, padx=5)
    file_entry = ttk.Entry(public_key_label, textvariable=private_key_var, width=50, font=C.MED_FONT)
    file_entry.pack(fill="x", padx=5, pady=5)

    key_label = ttk.LabelFrame(parent, text="Enter Key (16 bytes)")
    key_label.pack(anchor="w", pady=5, fill='x')

    g_key_button = ttk.Button(key_label, text="Generate", command=lambda: generate_random(key_value))
    g_key_button.pack(side=tk.RIGHT, padx=5)
    key_entry = ttk.Entry(key_label, font=C.BIG_FONT, textvariable=key_value)
    key_entry.pack(fill="x", padx=5, pady=5)

    iv_label = ttk.LabelFrame(parent, text="Enter IV (16 bytes)")
    iv_label.pack(anchor="w", pady=5, fill='x')

    g_key_button = ttk.Button(iv_label, text="Generate", command=lambda: generate_random(iv_value))
    g_key_button.pack(side=tk.RIGHT, padx=5)
    iv_entry = ttk.Entry(iv_label, font=C.BIG_FONT, textvariable=iv_value)
    iv_entry.pack(fill="x", padx=5, pady=5)

    # Submit button
    submit_btn = ttk.Button(parent, text="Encrypt", style="Big.TButton",
                            command=partial(encrypt_callback, public_key_var,private_key_var,file_path_var,key_entry, iv_entry), )
    submit_btn.pack(pady=30)

    return {"key": key_entry, "iv": iv_entry, "plaintext": file_path_var,"publickey" : public_key_var ,"privatekey":private_key_var}

def aes_kyber_encryption(parent, encrypt_callback):
    file_path_var = tk.StringVar()
    iv_value = tk.StringVar()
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

    public_key_label = ttk.LabelFrame(parent, text="Add kyber_public.key from the receiver")
    public_key_label.pack(anchor="w", pady=5, fill='x')

    select_public_button = ttk.Button(public_key_label, text="Select File", command=lambda: select_file(public_key_var))
    select_public_button.pack(side=tk.RIGHT, padx=5)
    file_entry = ttk.Entry(public_key_label, textvariable=public_key_var, width=50, font=C.MED_FONT)
    file_entry.pack(fill="x", padx=5, pady=5)

    iv_label = ttk.LabelFrame(parent, text="Enter IV (16 bytes)")
    iv_label.pack(anchor="w", pady=5, fill='x')

    g_key_button = ttk.Button(iv_label, text="Generate", command=lambda: generate_random(iv_value))
    g_key_button.pack(side=tk.RIGHT, padx=5)
    iv_entry = ttk.Entry(iv_label, font=C.BIG_FONT, textvariable=iv_value)
    iv_entry.pack(fill="x", padx=5, pady=5)

    # Submit button
    submit_btn = ttk.Button(parent, text="Encrypt", style="Big.TButton",
                            command=partial(encrypt_callback, public_key_var,file_path_var, iv_entry), )
    submit_btn.pack(pady=30)

    return {"iv": iv_entry, "plaintext": file_path_var,"publickey" : public_key_var }

# FORM_MAPPINGS now stores (Form Function, Encryption Function)
FORM_MAPPINGS = {
    "AES CBC": (aes_form, "aes_encrypt"),
    "AES CBC FILE": (aes_form_file, "process_and_save"),  # Encryption function name as string
    "AES CBC HYBRID": (aes_hybrid_encryption, "hybrid_encrypt_file"),
    "AES CBC KYBER": (aes_kyber_encryption, "kyber_aes_encrypt_file")
}
