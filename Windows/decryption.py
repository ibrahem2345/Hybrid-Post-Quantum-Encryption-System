import queue
import threading
import tkinter as tk
from tkinter import ttk

from Algorithms.AES_Hybrid_dec import decrypt_hybrid_file
from Algorithms.AES_Kyber_dec import kyber_aes_decrypt_file
from Algorithms.AES_XWing_dec import xwing_decrypt_file
from Algorithms.AESdec_file import process_and_restore
from Windows.decryption_forms import FORM_MAPPINGS
from Algorithms.AESdec import aes_decrypt
import CONFIG as C


DECRYPTION_FUNCTIONS = {
    "aes_decrypt": aes_decrypt,
    "process_and_restore" : process_and_restore,
    "decrypt_hybrid_file" : decrypt_hybrid_file,
    "kyber_aes_decrypt_file":kyber_aes_decrypt_file,
    "xwing_decrypt_file": xwing_decrypt_file,
}


class Decryption(tk.Toplevel):
    def __init__(self):
        super().__init__()
        self.title("Decryption Window")
        self.geometry("1920x1080")

        # styles
        style = ttk.Style()
        style.configure("TLabelframe.Label", font=C.MED_FONT)

        # Main layout frame
        main_frame = tk.Frame(self)
        main_frame.pack(fill="both", expand=True)

        # Left panel (40% width) - Algorithm selection & form inputs
        left_frame = tk.Frame(main_frame, width=800)
        left_frame.pack(side="left", fill="y",padx=5,pady=5)
        left_frame.pack_propagate(False)  # Prevent resizing

        self.option_add("*TCombobox*Listbox.font", C.SMA_FONT)

        select_frame = ttk.LabelFrame(left_frame, text="Select Algorithm", padding=10)
        select_frame.pack(fill=tk.X)
        self.algo_var = tk.StringVar()
        algo_dropdown = ttk.Combobox(select_frame,font=C.BIG_FONT, textvariable=self.algo_var, values=list(FORM_MAPPINGS.keys()),
                                     state="readonly")
        algo_dropdown.pack(fill="x", padx=5)
        algo_dropdown.bind("<<ComboboxSelected>>", lambda e: self.update_form())

        # Frame for dynamic forms
        self.form_frame = tk.Frame(left_frame)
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
        # Clear previous form
        for widget in self.form_frame.winfo_children():
            widget.destroy()

        algo = self.algo_var.get()
        if algo in FORM_MAPPINGS:
            form_class, decrypt_function_name = FORM_MAPPINGS[algo]
            decryption_function = DECRYPTION_FUNCTIONS.get(decrypt_function_name)

            if decryption_function:
                self.form_fields[algo] = form_class(self.form_frame,
                                                    lambda *args: self.decrypt_data(decryption_function, *args))

    def decrypt_data(self, function, *args):
        """Run function in a worker thread and show its result in the log.

        Tk widgets may only be touched by the thread that runs the main loop.
        The form values are therefore read here, before the thread starts, and
        the worker hands its result back through a queue that the main loop
        polls with after(). (v1.0 read and wrote widgets from the worker
        thread, which crashed with some Tcl/Tk builds.)
        """
        values = []
        for entry in args:
            if isinstance(entry, tk.Text):
                values.append(entry.get("1.0", "end-1c"))
            else:
                values.append(entry.get())
        results = queue.Queue()

        def worker():
            try:
                results.put(f"Decrypted: {function(*values)}\n")
            except Exception as e:
                results.put(f"Error: {e}\n")

        def poll():
            try:
                self.log(results.get_nowait())
            except queue.Empty:
                self.after(50, poll)

        threading.Thread(target=worker, daemon=True).start()
        self.after(50, poll)
