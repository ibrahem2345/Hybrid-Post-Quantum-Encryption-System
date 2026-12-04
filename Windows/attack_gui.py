

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
from Algorithms.rsa_module import generate_rsa_keys, rsa_encrypt, rsa_decrypt
from Algorithms.classical_shor import classical_shor
from Algorithms.quantum_shor import quantum_shor
import math
import os
import threading

# Largest RSA key the window generates (rsa_module.generate_rsa_keys allows 4 to 16 bits).
MAX_KEY_BITS = 16

# quantum_shor() builds a circuit of 3 * ceil(log2(n)) qubits. The local Aer simulator
# keeps the state vector in memory, up to 16 * 2**qubits bytes, which is 8 times more
# for every extra key bit. Measured with qiskit-aer 0.18 on a 4-core machine with
# 15 GB of RAM:
#    8-bit key (24 qubits): 0.2 to 4.8 s per attack (30 attacks), about 0.5 GB of memory
#    9-bit key (27 qubits): 17 to 45 s for each period-finding attempt, and an attack
#                           makes up to 20 of them: four attacks took 36 to 123 s, a
#                           fifth was stopped after 199 s; about 2.2 GB of memory
#   10-bit key (30 qubits): rejected by Aer, a 16 GiB state vector does not fit
# The simulated attack is therefore limited to keys of up to 8 bits.
MAX_SIMULATOR_QUBITS = 24

# quantum_shor() refuses circuits of more than 29 qubits on IBM hardware (keys of up to 9 bits).
MAX_IBM_QUBITS = 29

IBM_CREDENTIALS_HELP = (
    "IBM Quantum API token not found.\n"
    "Set the IBM_QUANTUM_TOKEN environment variable to your IBM Quantum Platform API key, "
    "then start the application again. For example:\n"
    "  Windows (PowerShell):  $env:IBM_QUANTUM_TOKEN = \"<your API key>\"\n"
    "  Windows (cmd):         set IBM_QUANTUM_TOKEN=<your API key>\n"
    "  Linux / macOS:         export IBM_QUANTUM_TOKEN=\"<your API key>\"\n"
    "The instance name is read from IBM_QUANTUM_INSTANCE (default: college).\n"
)


def shor_qubits(n):
    """Number of qubits quantum_shor() uses to factor n."""
    return 3 * math.ceil(math.log2(n))


def quantum_size_error(n, max_qubits, target):
    """Return a message if factoring n needs more than max_qubits qubits, else None."""
    qubits = shor_qubits(n)
    if qubits <= max_qubits:
        return None
    return (f"The key is too large for {target}: n = {n} ({n.bit_length()} bits) needs "
            f"{qubits} qubits and the limit is {max_qubits} qubits "
            f"(keys of up to {max_qubits // 3} bits).\n"
            "Generate a smaller key, or use the Classical Shor Attack, which works for "
            f"every key size up to {MAX_KEY_BITS} bits.\n")


class ShorRSAApp(tk.Toplevel):
    def __init__(self):
        super().__init__()
        self.title("RSA Encryption and Shor's Algorithm Attack")
        self.geometry("1000x700")
        self.configure(bg="#f0f0f0")

        # RSA keys
        self.public_key = None
        self.private_key = None

        main_frame = ttk.Frame(self, padding="10")
        main_frame.pack(fill=tk.BOTH, expand=True)

        # Split frame into two columns
        left_frame = ttk.Frame(main_frame, padding="10")
        left_frame.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)

        right_frame = ttk.Frame(main_frame, padding="10")
        right_frame.grid(row=0, column=1, sticky="nsew", padx=10, pady=10)

        main_frame.grid_columnconfigure(0, weight=1)
        main_frame.grid_columnconfigure(1, weight=1)
        main_frame.grid_rowconfigure(0, weight=1)

        
        # Key Generation
        key_frame = ttk.LabelFrame(left_frame, text="Key Generation", padding=10)
        key_frame.pack(fill="x", padx=10, pady=10)
        
        key_size_frame = ttk.Frame(key_frame)
        key_size_frame.pack(fill="x")
        ttk.Label(key_size_frame, text="Key Size (bits):").pack(side=tk.LEFT, padx=5, pady=5)
        self.key_size_var = tk.StringVar(value="8")
        ttk.Entry(key_size_frame, textvariable=self.key_size_var, width=10).pack(side=tk.LEFT, padx=5, pady=5)
        ttk.Button(key_size_frame, text="Generate RSA Keys", command=self.generate_keys).pack(side=tk.LEFT, padx=5, pady=5)

        self.key_display = scrolledtext.ScrolledText(left_frame, height=4, wrap=tk.WORD)
        self.key_display.pack(fill="x", expand=False, padx=10, pady=5)
        self.key_display.config(state='disabled')
        
        # Plaintext Input
        plaintext_frame = ttk.LabelFrame(left_frame, text="Plaintext Message", padding=10)
        plaintext_frame.pack(fill="x", padx=10, pady=10)
        self.plaintext_entry = ttk.Entry(plaintext_frame)
        self.plaintext_entry.pack(fill="x", padx=5, pady=5)
        ttk.Button(left_frame, text="Encrypt Message", command=self.encrypt_message).pack(pady=5)

        # Ciphertext Display
        ciphertext_label = ttk.Label(left_frame, text="Encrypted Ciphertext (integer list):")
        ciphertext_label.pack(fill="x", padx=10)
        self.ciphertext_display = scrolledtext.ScrolledText(left_frame, height=4, wrap=tk.WORD)
        self.ciphertext_display.pack(fill="both", expand=True, padx=10, pady=5)
        self.ciphertext_display.config(state='disabled')
        
        # Decryption
        ttk.Button(left_frame, text="Decrypt Message", command=self.decrypt_message).pack(pady=5)

        # Decrypted Message Display
        decrypted_label = ttk.Label(left_frame, text="Decrypted Message:")
        decrypted_label.pack(fill="x", padx=10)
        self.decrypted_display = tk.Text(left_frame, height=4, wrap=tk.WORD)
        self.decrypted_display.pack(fill="x", expand=False, padx=10, pady=5)
        self.decrypted_display.config(state='disabled')

        attack_frame = ttk.LabelFrame(right_frame, text="Shor's Algorithm Attacks", padding=10)
        attack_frame.pack(fill="x", padx=10, pady=10)
        
        attack_button_frame = ttk.Frame(attack_frame)
        attack_button_frame.pack()

        ttk.Button(attack_button_frame, text="Classical Shor Attack", command=self.run_classical_attack_thread).pack(side=tk.LEFT, padx=5, pady=5)
        ttk.Button(attack_button_frame, text="Simulated Shor Attack", command=self.run_quantum_attack_thread).pack(side=tk.LEFT, padx=5, pady=5)
        ttk.Button(attack_button_frame, text="IBM Hardware Shor", command=self.run_quantum_attack_ibm_thread).pack(side=tk.LEFT, padx=5, pady=5)
        
        attack_results_label = ttk.Label(right_frame, text="Attack Results:")
        attack_results_label.pack(fill="x", padx=10)
        
        self.attack_results_display = scrolledtext.ScrolledText(right_frame, height=4, wrap=tk.WORD)
        self.attack_results_display.pack(fill="both", expand=True, padx=10, pady=5)
        self.attack_results_display.config(state='disabled')

    def generate_keys(self):
        try:
            key_size = int(self.key_size_var.get())
            if key_size < 4:
                messagebox.showerror("Error", "Key size should be at least 4 bits.",parent=self)
                return
            if key_size > MAX_KEY_BITS:
                messagebox.showerror("Error", f"Key size too large. Max allowed is {MAX_KEY_BITS} bits.",parent=self)
                return
            self.public_key, self.private_key = generate_rsa_keys(key_size)
            e, n = self.public_key
            d, _ = self.private_key
            self.key_display.config(state='normal')
            self.key_display.delete(1.0, tk.END)
            self.key_display.insert(tk.END, f"Public key (e, n): ({e}, {n})\nPrivate key (d, n): ({d}, {n})")
            self.key_display.config(state='disabled')
            
            self.ciphertext_display.config(state='normal')
            self.ciphertext_display.delete(1.0, tk.END)
            self.ciphertext_display.config(state='disabled')
            self.decrypted_display.config(state='normal')
            self.decrypted_display.delete(1.0, tk.END)
            self.decrypted_display.config(state='disabled')
            self.attack_results_display.config(state='normal')
            self.attack_results_display.delete(1.0, tk.END)
            self.attack_results_display.config(state='disabled')
        except Exception as ex:
            messagebox.showerror("Error", f"Failed to generate keys: {ex}",parent=self)

    def encrypt_message(self):
        if not self.public_key:
            messagebox.showerror("Error", "Generate RSA keys first.",parent=self)
            return
        plaintext = self.plaintext_entry.get()
        if not plaintext:
            messagebox.showerror("Error", "Enter a plaintext message to encrypt.",parent=self)
            return
        try:
            ciphertext = rsa_encrypt(plaintext, self.public_key)
            ciphertext_str = ','.join(str(c) for c in ciphertext)
            self.ciphertext_display.config(state='normal')
            self.ciphertext_display.delete(1.0, tk.END)
            self.ciphertext_display.insert(tk.END, ciphertext_str)
            self.ciphertext_display.config(state='disabled')

            self.decrypted_display.config(state='normal')
            self.decrypted_display.delete(1.0, tk.END)
            self.decrypted_display.config(state='disabled')
            self.attack_results_display.config(state='normal')
            self.attack_results_display.delete(1.0, tk.END)
            self.attack_results_display.config(state='disabled')
        except Exception as ex:
            messagebox.showerror("Error", f"Encryption failed: {ex}",parent=self)

    def decrypt_message(self):
        if not self.private_key:
            messagebox.showerror("Error", "Generate RSA keys first.",parent=self)
            return
        ciphertext_str = self.ciphertext_display.get(1.0, tk.END).strip()
        if not ciphertext_str:
            messagebox.showerror("Error", "No ciphertext to decrypt.",parent=self)
            return
        try:
            ciphertext_list = [int(x) for x in ciphertext_str.split(',') if x.strip()]
            decrypted = rsa_decrypt(ciphertext_list, self.private_key)
            self.decrypted_display.config(state='normal')
            self.decrypted_display.delete(1.0, tk.END)
            self.decrypted_display.insert(tk.END, decrypted)
            self.decrypted_display.config(state='disabled')
        except Exception as ex:
            messagebox.showerror("Error", f"Decryption failed: {ex}",parent=self)

    def run_classical_attack_thread(self):
        thread = threading.Thread(target=self.classical_attack)
        thread.start()

    def run_quantum_attack_thread(self):
        thread = threading.Thread(target=self.quantum_attack)
        thread.start()

    def run_quantum_attack_ibm_thread(self):
        thread = threading.Thread(target=self.quantum_attack_ibm)
        thread.start()

    def classical_attack(self):
        if not self.public_key:
            messagebox.showerror("Error", "Generate RSA keys first.",parent=self)
            return
        _, n = self.public_key
        self.update_attack_results("Running Classical Shor Attack...\n")
        try:
            p, q = classical_shor(n)
            self.update_attack_results(f"Classical Shor result: {p} * {q} = {n}\n")
        except Exception as ex:
            self.update_attack_results(f"Classical Shor attack failed: {ex}\n")

    def quantum_attack(self):
        if not self.public_key:
            messagebox.showerror("Error", "Generate RSA keys first.",parent=self)
            return
        _, n = self.public_key
        size_error = quantum_size_error(n, MAX_SIMULATOR_QUBITS, "the local simulator")
        if size_error:
            self.update_attack_results(size_error)
            return
        self.update_attack_results("Running Quantum Shor Attack (Simulated)...\n")
        try:
            p, q = quantum_shor(n)
            self.update_attack_results(f"Quantum Shor result: {p}(p) * {q}(q) = {n}(n) \n")
        except Exception as ex:
            self.update_attack_results(f"Quantum Shor attack failed: {ex}\n")

    def quantum_attack_ibm(self):
        if not self.public_key:
            messagebox.showerror("Error", "Generate RSA keys first.",parent=self)
            return
        _, n = self.public_key
        size_error = quantum_size_error(n, MAX_IBM_QUBITS, "the IBM hardware attack")
        if size_error:
            self.update_attack_results(size_error)
            return
        ibm_token = os.environ.get("IBM_QUANTUM_TOKEN", "").strip()
        if not ibm_token:
            self.update_attack_results(IBM_CREDENTIALS_HELP)
            return
        self.update_attack_results("Running Quantum Shor Attack (IBM Hardware)...\n")
        try:
            p, q = quantum_shor(n, use_ibm_hardware=True, ibm_token=ibm_token)
            self.update_attack_results(f"IBM Quantum result: {p} * {q} = {n}\n")
        except Exception as ex:
            self.update_attack_results(f"IBM Quantum attack failed: {ex}\n")

    def update_attack_results(self, text):
        def append_text():
            self.attack_results_display.config(state='normal')
            self.attack_results_display.insert(tk.END, text)
            self.attack_results_display.see(tk.END)
            self.attack_results_display.config(state='disabled')
        self.after(0, append_text)