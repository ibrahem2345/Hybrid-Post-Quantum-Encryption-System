import threading
import tkinter as tk
from tkinter import ttk

import CONFIG as C
from Algorithms.AES_Hybrid_enc import hybrid_encrypt_file
from Algorithms.AES_Kyber_enc import kyber_aes_encrypt_file
from Algorithms.AES_XWing_enc import xwing_encrypt_file
from Algorithms.AES_file import process_and_save

from Windows.encryption_forms import FORM_MAPPINGS
from Algorithms.AES import aes_encrypt
from Windows.send_recive import FileTransferGUI

ENCRYPTION_FUNCTIONS = {
    "aes_encrypt": aes_encrypt,
    "process_and_save": process_and_save,
    "hybrid_encrypt_file" : hybrid_encrypt_file,
    "kyber_aes_encrypt_file" : kyber_aes_encrypt_file,
    "xwing_encrypt_file": xwing_encrypt_file,
}


class Encryption(tk.Toplevel):
    def __init__(self):
        super().__init__()
        self.title("Encryption Window")
        self.geometry("1920x1080")

        # styles
        style = ttk.Style()
        style.configure("TLabelframe.Label", font=C.MED_FONT)


        # Main layout frame
        main_frame = tk.Frame(self)
        main_frame.pack(fill="both", expand=True)

        left_frame = tk.Frame(main_frame, width=800)
        left_frame.pack(side="left", fill="y",padx=5,pady=5)
        left_frame.pack_propagate(False)  # Prevent resizing

        self.option_add("*TCombobox*Listbox.font", C.SMA_FONT)
        select_frame = ttk.LabelFrame(left_frame, text="Select Algorithm", padding=10)
        select_frame.pack(fill=tk.X)
        self.algo_var = tk.StringVar()
        algo_dropdown = ttk.Combobox(select_frame, textvariable=self.algo_var, values=list(FORM_MAPPINGS.keys()),
                                     state="readonly", font=C.MED_FONT)
        algo_dropdown.pack(fill="x", padx=5)
        algo_dropdown.bind("<<ComboboxSelected>>", lambda e: self.update_form())

        # Frame for dynamic forms
        self.form_frame = tk.Frame(left_frame, )
        self.form_frame.pack(fill="both", expand=True)

        # Dictionary to store form fields dynamically
        self.form_fields = {}

        # Right panel (60% width) - Logger output
        right_frame = tk.Frame(main_frame, width=360)
        right_frame.pack(side="right", fill="both", expand=True)
        right_frame.pack_propagate(False)

        right_label = ttk.LabelFrame(right_frame, text="Logger Output:")
        right_label.pack(anchor="w", pady=5)
        self.log_text = tk.Text(right_label, height=40, font=C.MED_FONT,state="disabled")
        self.log_text.pack(fill="both", expand=True, padx=5, pady=5,)

        # Close button
        ttk.Button(self, text="Close", command=self.destroy).pack(pady=10)

    def log(self, message):

        self.log_text.config(state='normal')

        self.log_text.insert(tk.END, f"{message}\n", 'log')
        self.log_text.see(tk.END)

        self.log_text.config(state='disabled')
        self.update_idletasks()
    def update_form(self):
        """Updates the form dynamically based on the selected algorithm."""
        # Clear previous form
        for widget in self.form_frame.winfo_children():
            widget.destroy()

        algo = self.algo_var.get()
        if algo in FORM_MAPPINGS:
            form_class, encrypt_function_name = FORM_MAPPINGS[algo]
            encryption_function = ENCRYPTION_FUNCTIONS.get(encrypt_function_name)

            if encryption_function:
                self.form_fields[algo] = form_class(self.form_frame,
                                                    lambda *args: self.encrypt_data(encryption_function, *args))

    # def encrypt_data(self, encrypt_function, *args):
    #     try:
    #         values = []
    #         for entry in args:
    #             if isinstance(entry, tk.Text):
    #                 value = entry.get("1.0", "end-1c")
    #             else:
    #                 value = entry.get()
    #             values.append(value)
    #         encrypted_text = encrypt_function(*values)
    #         self.log(f"Encrypt: {encrypted_text}\n")
    #     except Exception as e:
    #         self.log(f"Error: {str(e)}\n")
    def encrypt_data(self, encrypt_function, *args):
        def worker():
            try:
                values = []
                for entry in args:
                    if isinstance(entry, tk.Text):
                        value = entry.get("1.0", "end-1c")
                    else:
                        value = entry.get()
                    values.append(value)

                result = encrypt_function(*values)

                # Safe logging from background thread using `after`
                self.after(0, self.log, f"Encrypt: {result}\n")

                # self.destroy()
                # transfer_window = FileTransferGUI()
            except Exception as e:
                self.after(0, self.log, f"Error: {str(e)}\n")

        # Run the encryption in a separate thread
        threading.Thread(target=worker, daemon=True).start()