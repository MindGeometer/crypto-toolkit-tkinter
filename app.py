import sys
import os
import math
import random
import threading, queue
import tkinter as tk
from tkinter import font as tkfont, filedialog, messagebox

sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'ciphers'))
import pyperclip
from transpositionEncrypt import encryptMessage as tp_encrypt
from transpositionDecrypt import decryptMessage as tp_decrypt
import detectEnglish
from cryptomath import gcd, findModInverse
from simpleSubCipher import (encryptMessage as ss_encrypt,
                              decryptMessage as ss_decrypt,
                              keyIsValid as ss_key_valid,
                              getRandomKey as ss_random_key)
from vigenereCipher import encryptMessage as vg_encrypt, decryptMessage as vg_decrypt
import vigenereHacker
import freqAnalysis
from playfairCipher import (encryptMessage as pf_encrypt,
                             decryptMessage as pf_decrypt,
                             buildSquare as pf_build_square)
from bookCipher import (encryptMessage as bk_encrypt,
                        decryptMessage as bk_decrypt)
import primeNum
import makePublicPrivateKeys as rsa_keys
import publicKeyCipher as rsa_pkc   # 편집 가능한 심볼 집합을 호출 직전 SYMBOLS로 주입하기 위해
from publicKeyCipher import (encryptMessage as rsa_encrypt_blocks,
                             decryptMessage as rsa_decrypt_blocks,
                             getBlocksFromText as rsa_get_blocks,
                             SYMBOLS as RSA_SYMBOLS)


# ── Logic ─────────────────────────────────────────────────────────────────────

def _dedup(s: str) -> str:
    seen = set()
    out = []
    for c in s:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return ''.join(out)


DEFAULT_SYMBOLS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz1234567890 !?.'

SS_LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
SS_DEFAULT_KEY = 'LFWOAYUISVKMNXPBDCRJTQEGHZ'


def reverse_cipher(text: str) -> str:
    return text[::-1]


def caesar_translate(message: str, key: int, mode: str,
                     symbols: str, case_sensitive: bool) -> str:
    if not symbols:
        return message
    if not case_sensitive:
        symbols = _dedup(symbols.upper())
        message = message.upper()
    n = len(symbols)
    out = []
    for ch in message:
        if ch in symbols:
            idx = symbols.index(ch)
            new_idx = (idx + key) % n if mode == 'encrypt' else (idx - key) % n
            out.append(symbols[new_idx])
        else:
            out.append(ch)
    return ''.join(out)


def affine_translate(message: str, key_a: int, key_b: int, mode: str,
                     symbols: str, case_sensitive: bool):
    if not case_sensitive:
        symbols = _dedup(symbols.upper())
        message = message.upper()
    n = len(symbols)
    inv = None
    if mode == 'decrypt':
        inv = findModInverse(key_a, n)
        if inv is None:
            return None
    out = []
    for ch in message:
        idx = symbols.find(ch)
        if idx == -1:
            out.append(ch)
        elif mode == 'encrypt':
            out.append(symbols[(idx * key_a + key_b) % n])
        else:
            out.append(symbols[((idx - key_b) * inv) % n])
    return ''.join(out)


def rsa_generate_keypair(keySize):
    """makePublicPrivateKeys.generateKey를 미러링하되 p·q·phi·e·d 중간값을 모두 노출.
    원본 파일은 (n,e)/(n,d)만 반환하므로 디스플레이용으로 별도 구현한다."""
    p = q = 0
    while p == q:
        p = primeNum.generateLargePrime(keySize)
        q = primeNum.generateLargePrime(keySize)
    n = p * q
    phi = (p - 1) * (q - 1)
    while True:
        e = random.randrange(2 ** (keySize - 1), 2 ** keySize)   # e도 keySize 비트
        if gcd(e, phi) == 1:
            break
    d = findModInverse(e, phi)
    return {"p": p, "q": q, "n": n, "phi": phi, "e": e, "d": d, "keySize": keySize}


# ── Colors ────────────────────────────────────────────────────────────────────

COLORS = {
    "bg":            "#1e1e2e",
    "sidebar_bg":    "#181825",
    "panel_bg":      "#1e1e2e",
    "accent":        "#cba6f7",
    "accent_hover":  "#d9baff",
    "accent_dim":    "#313244",
    "text":          "#cdd6f4",
    "subtext":       "#a6adc8",
    "surface":       "#313244",
    "surface_hover": "#3d3f52",
    "surface2":      "#45475a",
    "surface2_hover":"#585b70",
    "green":         "#a6e3a1",
    "red":           "#f38ba8",
    "border":        "#45475a",
    "yellow":        "#f9e2af",
}

# ── Cipher registry ───────────────────────────────────────────────────────────

CIPHERS = [
    {
        "name": "Reverse Cipher",
        "type": "reverse",
        "description": "Reverses the order of every character in the message.\n"
                       "Encryption and decryption are the same operation.",
    },
    {
        "name": "Caesar Cipher",
        "type": "caesar",
        "description": "Shifts each symbol in the message by a fixed key within a defined symbol set.",
    },
    {
        "name": "Transposition Cipher",
        "type": "transposition",
        "description": "Arranges the message into a grid with the key as the number of columns, "
                       "then reads down each column to produce the ciphertext.",
    },
    {
        "name": "Affine Cipher",
        "type": "affine",
        "description": "Maps each symbol with C = (P·A + B) mod n, where A is the multiplicative "
                       "key, B the additive key, and n the symbol-set size. "
                       "Key A must be coprime with n for decryption to be possible.",
    },
    {
        "name": "Simple Sub",
        "type": "simplesub",
        "description": "Substitutes each letter using a key that is a permutation of the "
                       "A–Z alphabet. Case is preserved and 26! possible keys make brute "
                       "force infeasible — Auto Decrypt uses English word-pattern analysis instead.",
    },
    {
        "name": "Playfair Cipher",
        "type": "playfair",
        "description": "다이그래프(2글자 쌍) 치환 암호. 키워드로 5×5 격자를 구성하고, "
                       "두 글자씩 묶어 같은 행·열·사각형 규칙으로 치환한다. "
                       "J는 I로 병합되며, 동일 글자 쌍에는 필러(X)가 삽입된다.",
    },
    {
        "name": "Vigenère Cipher 1",
        "type": "vigenere1",
        "description": "Polyalphabetic substitution cipher. Each letter is shifted by the "
                       "corresponding letter of a repeating keyword. Auto Decrypt supports "
                       "two methods: dictionary attack (word keys) and frequency analysis "
                       "(arbitrary keys via Kasiski examination).",
    },
    {
        "name": "Vigenère Cipher 2",
        "type": "vigenere2",
        "description": "Counts how often each letter A–Z appears in the text and plots the "
                       "distribution as a bar chart. Works even on ciphertext with no spaces, "
                       "where English-word detection fails — compare the shape against English "
                       "letter frequencies to break substitution and Vigenère ciphers.",
    },
    {
        "name": "Book Cipher",
        "type": "book",
        "description": "참조 텍스트(책)의 단어 위치 번호로 메시지를 암호화합니다.\n"
                       "각 글자 → 그 글자로 시작하는 단어의 위치 번호. 후보가 여럿이면 매번 랜덤 선택.\n"
                       "복호화는 번호 → 해당 위치 단어의 첫 글자로 되돌립니다. 공백은 '/' 토큰으로 보존됩니다.",
    },
    {
        "name": "RSA Public-Key",
        "type": "rsa",
        "description": "공개키로 암호화하고 개인키로 복호화하는 비대칭 암호.\n"
                       "키 쌍을 생성한 뒤 메시지를 블록 정수로 변환해 modular "
                       "exponentiation(c = m^e mod n)으로 암호화한다.",
    },
]


# ── App ───────────────────────────────────────────────────────────────────────

class CipherToolApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Cryptography Tool")
        self.configure(bg=COLORS["bg"])
        self.minsize(880, 640)
        self.geometry("1080x800")
        self._active_idx = -1
        self._setup_fonts()
        self._build_layout()
        self._show_home()

    # ── Fonts ─────────────────────────────────────────────────────────────────

    def _setup_fonts(self):
        self.font_body     = tkfont.Font(family="SF Pro Text",    size=13)
        self.font_mono     = tkfont.Font(family="SF Mono",        size=12)
        self.font_mono_lg  = tkfont.Font(family="SF Mono",        size=13)
        self.font_title    = tkfont.Font(family="SF Pro Display", size=20, weight="bold")
        self.font_label    = tkfont.Font(family="SF Pro Text",    size=11)
        self.font_small    = tkfont.Font(family="SF Pro Text",    size=10)
        self.font_side     = tkfont.Font(family="SF Pro Text",    size=13)
        self.font_header   = tkfont.Font(family="SF Pro Text",    size=10, weight="bold")
        self.font_sec      = tkfont.Font(family="SF Pro Text",    size=10, weight="bold")
        self.font_home_sub  = tkfont.Font(family="SF Pro Text",    size=13, weight="bold")
        self.font_home_title= tkfont.Font(family="SF Pro Display", size=30, weight="bold")
        self.font_wheel_out = tkfont.Font(family="SF Mono",        size=9)
        self.font_wheel_in  = tkfont.Font(family="SF Mono",        size=8)
        self.font_wheel_ctr = tkfont.Font(family="SF Mono",        size=18, weight="bold")

    # ── Main layout ───────────────────────────────────────────────────────────

    def _build_layout(self):
        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=0)
        self.grid_columnconfigure(2, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self._build_sidebar()
        tk.Frame(self, width=1, bg=COLORS["border"]).grid(row=0, column=1, sticky="ns")
        self._panel_frame = tk.Frame(self, bg=COLORS["panel_bg"])
        self._panel_frame.grid(row=0, column=2, sticky="nsew")
        self._panel_frame.grid_rowconfigure(0, weight=1)
        self._panel_frame.grid_columnconfigure(0, weight=1)

    def _build_sidebar(self):
        sidebar = tk.Frame(self, bg=COLORS["sidebar_bg"], width=200)
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)
        hdr = tk.Frame(sidebar, bg=COLORS["sidebar_bg"], cursor="hand2")
        hdr.pack(fill="x")
        hdr_lbl = tk.Label(hdr, text="⌂  CIPHERS", bg=COLORS["sidebar_bg"],
                           fg=COLORS["subtext"], font=self.font_header,
                           anchor="w", padx=16, pady=14)
        hdr_lbl.pack(fill="x")
        for w in (hdr, hdr_lbl):
            w.bind("<Button-1>", lambda e: self._show_home())
            w.bind("<Enter>",    lambda e: hdr_lbl.config(fg=COLORS["text"]))
            w.bind("<Leave>",    lambda e: hdr_lbl.config(fg=COLORS["subtext"]))
        tk.Frame(sidebar, height=1, bg=COLORS["border"]).pack(fill="x")
        self._sidebar_buttons = []
        for i, c in enumerate(CIPHERS):
            btn = tk.Label(sidebar, text=c["name"], bg=COLORS["sidebar_bg"],
                           fg=COLORS["subtext"], font=self.font_side,
                           anchor="w", padx=16, pady=10, cursor="hand2")
            btn.pack(fill="x")
            btn.bind("<Button-1>", lambda e, idx=i: self._select_cipher(idx))
            btn.bind("<Enter>",    lambda e, b=btn: b.config(fg=COLORS["text"]))
            btn.bind("<Leave>",    lambda e, b=btn, idx=i: self._restore_btn_color(b, idx))
            self._sidebar_buttons.append(btn)

    def _restore_btn_color(self, btn, idx):
        btn.config(fg=COLORS["accent"] if idx == self._active_idx else COLORS["subtext"])

    def _reset_panel_grid(self):
        for r in range(4):
            self._panel_frame.grid_rowconfigure(r, weight=0, minsize=0)
        for c in range(3):
            self._panel_frame.grid_columnconfigure(c, weight=0, minsize=0)

    def _wheel_units(self, delta):
        # On macOS, MouseWheel/trackpad delta values are small integers
        # (often ±1), NOT multiples of 120 as on Windows. Dividing by 120
        # truncates to 0 and kills scrolling, so scroll by the raw delta.
        if sys.platform == "darwin":
            return -1 * delta
        return int(-1 * (delta / 120))

    def _select_cipher(self, idx):
        self._active_idx = idx
        self.unbind_all("<MouseWheel>")
        for i, btn in enumerate(self._sidebar_buttons):
            btn.config(fg=COLORS["accent"] if i == idx else COLORS["subtext"],
                       bg=COLORS["accent_dim"] if i == idx else COLORS["sidebar_bg"])
        for w in self._panel_frame.winfo_children():
            w.destroy()
        self._reset_panel_grid()
        c = CIPHERS[idx]
        if c["type"] == "caesar":
            self._build_caesar_panel(self._panel_frame, c)
        elif c["type"] == "transposition":
            self._build_transposition_panel(self._panel_frame, c)
        elif c["type"] == "affine":
            self._build_affine_panel(self._panel_frame, c)
        elif c["type"] == "simplesub":
            self._build_simplesub_panel(self._panel_frame, c)
        elif c["type"] == "playfair":
            self._build_playfair_panel(self._panel_frame, c)
        elif c["type"] == "vigenere1":
            self._build_vigenere_panel(self._panel_frame, c)
        elif c["type"] == "vigenere2":
            self._build_freqanalysis_panel(self._panel_frame, c)
        elif c["type"] == "book":
            self._build_book_panel(self._panel_frame, c)
        elif c["type"] == "rsa":
            self._build_rsa_panel(self._panel_frame, c)
        else:
            self._build_reverse_panel(self._panel_frame, c)

    # ── Shared helpers ────────────────────────────────────────────────────────

    def _btn(self, parent, text, command, bg, fg, font=None,
             padx=18, pady=7, hover_bg=None):
        """Label-based button that keeps its color regardless of window focus."""
        lbl = tk.Label(parent, text=text, bg=bg, fg=fg,
                       font=font or self.font_body,
                       padx=padx, pady=pady, cursor="hand2")
        lbl.bind("<Button-1>", lambda e: command())
        hbg = hover_bg or bg
        lbl.bind("<Enter>", lambda e: lbl.config(bg=hbg))
        lbl.bind("<Leave>", lambda e: lbl.config(bg=bg))
        return lbl

    def _sec_label(self, parent, row, text, pady_top=18):
        tk.Label(parent, text=text, bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w"
                 ).grid(row=row, column=0, columnspan=10, sticky="w",
                        pady=(pady_top, 0))

    def _make_textbox(self, parent, height, editable=True, fg=None):
        fg = fg or COLORS["text"]
        frame = tk.Frame(parent, bg=COLORS["surface"], highlightthickness=1,
                         highlightbackground=COLORS["border"])
        vsb = tk.Scrollbar(frame, orient="vertical",
                           bg=COLORS["surface2"], troughcolor=COLORS["surface"],
                           activebackground=COLORS["accent"], relief="flat", width=10)
        box = tk.Text(frame, height=height, bg=COLORS["surface"], fg=fg,
                      insertbackground=COLORS["accent"], font=self.font_mono,
                      relief="flat", padx=12, pady=10, wrap="word",
                      state="normal" if editable else "disabled",
                      undo=editable, yscrollcommand=vsb.set)
        vsb.config(command=box.yview)
        vsb.pack(side="right", fill="y")
        box.pack(side="left", fill="both", expand=True)
        return frame, box

    def _write_output(self, box, text):
        box.config(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", text)
        box.config(state="disabled")

    def _load_file(self, input_box, on_change):
        path = filedialog.askopenfilename(
            title="Open text file",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
        )
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                content = f.read()
        except Exception:
            return
        input_box.delete("1.0", "end")
        input_box.insert("1.0", content)
        on_change()

    def _do_copy(self, box, status_var):
        text = box.get("1.0", "end-1c")
        if not text:
            status_var.set("Nothing to copy.")
            return
        pyperclip.copy(text)
        status_var.set("Copied!")
        self.after(2000, lambda: status_var.set(""))

    # ── Home panel ───────────────────────────────────────────────────────────

    def _show_home(self):
        self._active_idx = -1
        self.unbind_all("<MouseWheel>")
        for btn in self._sidebar_buttons:
            btn.config(fg=COLORS["subtext"], bg=COLORS["sidebar_bg"])
        for w in self._panel_frame.winfo_children():
            w.destroy()
        self._reset_panel_grid()
        self._build_home_panel(self._panel_frame)

    def _build_home_panel(self, parent):
        parent.grid_rowconfigure(0, weight=1)
        parent.grid_rowconfigure(1, weight=0)
        parent.grid_rowconfigure(2, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        center = tk.Frame(parent, bg=COLORS["panel_bg"])
        center.grid(row=1, column=0)

        tk.Label(center, text="CIPHER  TOOL",
                 bg=COLORS["panel_bg"], fg=COLORS["accent"],
                 font=self.font_home_title).pack()

        tk.Label(center, text="cryptography toolkit",
                 bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_home_sub).pack(pady=(6, 0))

        tk.Frame(center, height=1, bg=COLORS["border"]).pack(fill="x", pady=(24, 20))

        wsize = 280
        wheel = tk.Canvas(center, width=wsize, height=wsize,
                          bg=COLORS["panel_bg"], highlightthickness=0)
        wheel.pack()
        self._draw_cipher_wheel(wheel, wsize)

        tk.Label(center, text="Caesar Cipher  ·  key = 3",
                 bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_small).pack(pady=(10, 0))

        tk.Frame(center, height=1, bg=COLORS["border"]).pack(fill="x", pady=(24, 20))

        tk.Label(center, text="사이드바에서 암호를 선택하세요",
                 bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_label).pack()

    def _draw_cipher_wheel(self, canvas, size):
        cx = cy = size / 2
        r_out = size * 0.464   # outer edge of outer ring
        r_mid = size * 0.310   # boundary between rings
        r_in  = size * 0.175   # center disc edge

        r_txt_out = (r_out + r_mid) / 2
        r_txt_in  = (r_mid + r_in)  / 2

        # Rings (drawn back-to-front)
        canvas.create_oval(cx-r_out, cy-r_out, cx+r_out, cy+r_out,
                           fill=COLORS["surface"], outline=COLORS["border"], width=1)
        canvas.create_oval(cx-r_mid, cy-r_mid, cx+r_mid, cy+r_mid,
                           fill=COLORS["surface2"], outline=COLORS["border"], width=1)
        canvas.create_oval(cx-r_in, cy-r_in, cx+r_in, cy+r_in,
                           fill=COLORS["accent_dim"], outline=COLORS["accent"], width=2)

        canvas.create_text(cx, cy, text="3",
                           fill=COLORS["accent"], font=self.font_wheel_ctr)

        n = 26
        for i in range(n):
            tick  = math.radians(-90 + i * 360 / n)
            mid   = math.radians(-90 + (i + 0.5) * 360 / n)

            # Tick marks on outer edge
            canvas.create_line(
                cx + (r_out - 5) * math.cos(tick), cy + (r_out - 5) * math.sin(tick),
                cx + r_out       * math.cos(tick), cy + r_out       * math.sin(tick),
                fill=COLORS["border"], width=1)

            # Tick marks on ring boundary
            canvas.create_line(
                cx + r_mid       * math.cos(tick), cy + r_mid       * math.sin(tick),
                cx + (r_mid - 5) * math.cos(tick), cy + (r_mid - 5) * math.sin(tick),
                fill=COLORS["border"], width=1)

            # Plain alphabet — outer ring
            canvas.create_text(
                cx + r_txt_out * math.cos(mid), cy + r_txt_out * math.sin(mid),
                text=chr(65 + i), fill=COLORS["text"], font=self.font_wheel_out)

            # Cipher alphabet — inner ring (key = 3)
            canvas.create_text(
                cx + r_txt_in * math.cos(mid), cy + r_txt_in * math.sin(mid),
                text=chr(65 + (i + 3) % 26), fill=COLORS["green"], font=self.font_wheel_in)

    # ── Reverse Cipher panel ──────────────────────────────────────────────────

    def _build_reverse_panel(self, parent, cipher):
        parent.grid_rowconfigure(0, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        outer = tk.Frame(parent, bg=COLORS["panel_bg"])
        outer.grid(sticky="nsew", padx=32, pady=28)
        outer.grid_columnconfigure(0, weight=1)
        outer.grid_rowconfigure(4, weight=1)

        # Title & description
        tk.Label(outer, text=cipher["name"], bg=COLORS["panel_bg"], fg=COLORS["text"],
                 font=self.font_title, anchor="w").grid(row=0, column=0, sticky="w")
        tk.Label(outer, text=cipher["description"], bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_label, anchor="w",
                 justify="left", wraplength=640
                 ).grid(row=1, column=0, sticky="w", pady=(4, 0))

        # Button row — below title/description
        brow = tk.Frame(outer, bg=COLORS["panel_bg"])
        brow.grid(row=2, column=0, sticky="w", pady=(16, 0))

        self._rv_status = tk.StringVar()
        self._btn(brow, "Encrypt / Decrypt", self._rv_run_full,
                  bg=COLORS["accent"], fg=COLORS["bg"],
                  hover_bg=COLORS["accent_hover"]
                  ).pack(side="left")
        self._btn(brow, "Clear", self._rv_clear,
                  bg=COLORS["surface2"], fg="#ffffff",
                  hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left", padx=(8, 0))
        self._btn(brow, "Copy Output",
                  lambda: self._do_copy(self._rv_out, self._rv_status),
                  bg=COLORS["surface"], fg="#ffffff",
                  padx=18, pady=7, hover_bg=COLORS["surface_hover"]
                  ).pack(side="left", padx=(8, 0))
        self._btn(brow, "Load .txt",
                  lambda: self._load_file(self._rv_in, self._rv_update),
                  bg=COLORS["surface2"], fg=COLORS["yellow"],
                  padx=18, pady=7, hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left", padx=(8, 0))
        tk.Label(brow, textvariable=self._rv_status, bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_label
                 ).pack(side="left", padx=(10, 0))

        # Divider
        tk.Frame(outer, height=1, bg=COLORS["border"]
                 ).grid(row=3, column=0, sticky="ew", pady=(14, 0))

        # Side-by-side INPUT / OUTPUT
        io_frame = tk.Frame(outer, bg=COLORS["panel_bg"])
        io_frame.grid(row=4, column=0, sticky="nsew", pady=(14, 0))
        io_frame.grid_columnconfigure(0, weight=1)
        io_frame.grid_columnconfigure(1, weight=1)
        io_frame.grid_rowconfigure(1, weight=1)

        inp_hdr = tk.Frame(io_frame, bg=COLORS["panel_bg"])
        inp_hdr.grid(row=0, column=0, sticky="ew", pady=(0, 4))
        tk.Label(inp_hdr, text="INPUT", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w").pack(side="left")
        self._rv_len_lbl = tk.Label(inp_hdr, text="", bg=COLORS["panel_bg"],
                                    fg=COLORS["subtext"], font=self.font_small)
        self._rv_len_lbl.pack(side="left", padx=(8, 0))

        tk.Label(io_frame, text="OUTPUT", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w"
                 ).grid(row=0, column=1, sticky="w", padx=(12, 0), pady=(0, 4))

        inf, self._rv_in = self._make_textbox(io_frame, 20)
        inf.grid(row=1, column=0, sticky="nsew")
        self._rv_in.bind("<KeyRelease>", lambda e: self._rv_update())

        outf, self._rv_out = self._make_textbox(io_frame, 20, editable=False,
                                                fg=COLORS["green"])
        outf.grid(row=1, column=1, sticky="nsew", padx=(12, 0))

    def _rv_update(self):
        text = self._rv_in.get("1.0", "end-1c")
        n = len(text)
        self._rv_len_lbl.config(text=f"({n}자)" if n > 0 else "")
        self._write_output(self._rv_out, reverse_cipher(text) if text else "")

    def _rv_run_full(self):
        self._rv_update()

    def _rv_clear(self):
        self._rv_full_mode = False
        self._rv_in.delete("1.0", "end")
        self._rv_len_lbl.config(text="")
        self._write_output(self._rv_out, "")
        self._rv_status.set("")

    # ── Caesar Cipher panel ───────────────────────────────────────────────────

    def _build_caesar_panel(self, parent, cipher):
        parent.grid_rowconfigure(0, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        outer = tk.Frame(parent, bg=COLORS["panel_bg"])
        outer.grid(row=0, column=0, sticky="nsew", padx=32, pady=28)
        outer.grid_columnconfigure(0, weight=1)
        outer.grid_rowconfigure(7, weight=1)

        # ── Title ─────────────────────────────────────────────────────────────
        tk.Label(outer, text=cipher["name"], bg=COLORS["panel_bg"],
                 fg=COLORS["text"], font=self.font_title, anchor="w"
                 ).grid(row=0, column=0, sticky="w")
        tk.Label(outer, text=cipher["description"], bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_label, anchor="w",
                 justify="left", wraplength=720
                 ).grid(row=1, column=0, sticky="w", pady=(4, 0))

        # ── Mode + Key + Default + Historical Preset ──────────────────────────
        ctrl = tk.Frame(outer, bg=COLORS["panel_bg"])
        ctrl.grid(row=2, column=0, sticky="w", pady=(16, 0))

        tk.Label(ctrl, text="Mode:", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_label).pack(side="left", padx=(0, 8))

        self._cc_mode = tk.StringVar(value="encrypt")
        tog = tk.Frame(ctrl, bg=COLORS["surface2"])
        tog.pack(side="left")
        self._cc_enc_lbl = tk.Label(tog, text="Encrypt", font=self.font_label,
                                    padx=16, pady=6, cursor="hand2")
        self._cc_dec_lbl = tk.Label(tog, text="Decrypt", font=self.font_label,
                                    padx=16, pady=6, cursor="hand2")
        self._cc_enc_lbl.pack(side="left")
        self._cc_dec_lbl.pack(side="left")
        self._cc_enc_lbl.bind("<Button-1>", lambda e: self._cc_set_mode("encrypt"))
        self._cc_dec_lbl.bind("<Button-1>", lambda e: self._cc_set_mode("decrypt"))
        self._cc_refresh_toggle()

        tk.Label(ctrl, text="Key:", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_label).pack(side="left", padx=(24, 8))

        vcmd = (self.register(self._cc_key_validate), "%P")
        self._cc_key_var = tk.StringVar(value="13")
        self._cc_key_spin = tk.Spinbox(ctrl, from_=0, to=999,
                                       textvariable=self._cc_key_var, width=5,
                                       validate="key", validatecommand=vcmd,
                                       bg=COLORS["surface"], fg=COLORS["text"],
                                       insertbackground=COLORS["accent"],
                                       buttonbackground=COLORS["surface2"],
                                       font=self.font_mono, relief="flat",
                                       highlightthickness=1,
                                       highlightbackground=COLORS["border"],
                                       command=self._cc_run)
        self._cc_key_spin.pack(side="left")
        self._cc_key_spin.bind("<KeyRelease>", lambda e: self._cc_run())

        self._cc_key_hint = tk.Label(ctrl, text="", bg=COLORS["panel_bg"],
                                     fg=COLORS["subtext"], font=self.font_small)
        self._cc_key_hint.pack(side="left", padx=(8, 0))

        # Default button
        tk.Frame(ctrl, width=16, bg=COLORS["panel_bg"]).pack(side="left")
        self._btn(ctrl, "Default", self._cc_reset_symbols,
                  bg=COLORS["surface2"], fg="#ffffff", font=self.font_label,
                  padx=12, pady=5, hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left")

        # Historical Preset — button left, description right
        hp_frame = tk.Frame(ctrl, bg=COLORS["panel_bg"])
        hp_frame.pack(side="left", padx=(8, 0))
        self._btn(hp_frame, "Historical Preset", self._cc_historical,
                  bg=COLORS["surface2"], fg=COLORS["yellow"],
                  font=self.font_small, padx=12, pady=5,
                  hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left")
        tk.Label(hp_frame, text="A–Z · key=3 · case‑insensitive",
                 bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_small).pack(side="left", padx=(8, 0))

        # ── SYMBOLS ───────────────────────────────────────────────────────────
        self._sec_label(outer, 3, "SYMBOLS", pady_top=14)

        sym_container = tk.Frame(outer, bg=COLORS["panel_bg"])
        sym_container.grid(row=4, column=0, sticky="ew", pady=(6, 0))
        sym_container.grid_columnconfigure(0, weight=1)

        # Left: textbox + effective display stacked
        left_col = tk.Frame(sym_container, bg=COLORS["panel_bg"])
        left_col.grid(row=0, column=0, sticky="ew")
        left_col.grid_columnconfigure(0, weight=1)

        sym_frame = tk.Frame(left_col, bg=COLORS["surface"], highlightthickness=1,
                             highlightbackground=COLORS["border"])
        sym_frame.grid(row=0, column=0, sticky="ew")
        self._cc_sym = tk.Text(sym_frame, height=2, bg=COLORS["surface"],
                               fg=COLORS["text"], insertbackground=COLORS["accent"],
                               font=self.font_mono, relief="flat",
                               padx=12, pady=8, wrap="char", undo=True)
        self._cc_sym.pack(fill="x")
        self._cc_sym.insert("1.0", DEFAULT_SYMBOLS)
        self._cc_sym.bind("<KeyRelease>", lambda e: self._cc_sym_changed())

        eff_outer = tk.Frame(left_col, bg=COLORS["surface"], highlightthickness=1,
                             highlightbackground=COLORS["border"])
        eff_outer.grid(row=1, column=0, sticky="ew", pady=(6, 0))

        eff_hdr = tk.Frame(eff_outer, bg=COLORS["surface"])
        eff_hdr.pack(fill="x", padx=12, pady=(8, 2))
        tk.Label(eff_hdr, text="Effective SYMBOLS", bg=COLORS["surface"],
                 fg=COLORS["subtext"], font=self.font_small).pack(side="left")
        self._cc_cnt_lbl = tk.Label(eff_hdr, text="", bg=COLORS["surface"],
                                    fg=COLORS["subtext"], font=self.font_small)
        self._cc_cnt_lbl.pack(side="left", padx=(8, 0))

        self._cc_eff_lbl = tk.Label(eff_outer, text="", bg=COLORS["surface"],
                                    fg=COLORS["accent"], font=self.font_mono,
                                    anchor="w", justify="left", wraplength=500,
                                    padx=12, pady=8)
        self._cc_eff_lbl.pack(fill="x", anchor="w")

        # Right: buttons stacked vertically
        btn_col = tk.Frame(sym_container, bg=COLORS["panel_bg"])
        btn_col.grid(row=0, column=1, sticky="ns", padx=(10, 0))

        for lbl, chars in [("A–Z", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
                            ("a–z", "abcdefghijklmnopqrstuvwxyz"),
                            ("0–9", "0123456789")]:
            self._btn(btn_col, lbl, lambda ch=chars: self._cc_add_symbols(ch),
                      bg=COLORS["surface2"], fg="#ffffff", font=self.font_label,
                      padx=12, pady=5, hover_bg=COLORS["surface2_hover"]
                      ).pack(fill="x", pady=(0, 4))

        self._cc_case_var = tk.BooleanVar(value=True)
        tk.Checkbutton(btn_col, text="Case sensitive",
                       variable=self._cc_case_var,
                       bg=COLORS["panel_bg"], fg=COLORS["text"],
                       activebackground=COLORS["panel_bg"],
                       activeforeground=COLORS["text"],
                       selectcolor=COLORS["surface2"],
                       font=self.font_label,
                       command=self._cc_sym_changed).pack(anchor="w", pady=(2, 0))

        # ── Button row ────────────────────────────────────────────────────────
        brow = tk.Frame(outer, bg=COLORS["panel_bg"])
        brow.grid(row=5, column=0, sticky="w", pady=(14, 0))

        self._cc_status = tk.StringVar()
        self._cc_hack_running = False
        self._cc_hack_key = 0
        self._btn(brow, "Clear", self._cc_clear,
                  bg=COLORS["surface2"], fg="#ffffff",
                  hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left")
        self._btn(brow, "Copy Output",
                  lambda: self._do_copy(self._cc_out, self._cc_status),
                  bg=COLORS["surface"], fg="#ffffff",
                  padx=18, pady=7, hover_bg=COLORS["surface_hover"]
                  ).pack(side="left", padx=(8, 0))
        self._btn(brow, "Load .txt",
                  lambda: self._load_file(self._cc_in, self._cc_run),
                  bg=COLORS["surface2"], fg=COLORS["yellow"],
                  padx=18, pady=7, hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left", padx=(8, 0))
        _CC_EXAMPLE = (
            "nyr N.vNwz5uNz5Ns6620Nz0N3z2v\n"
            " yvNwz9vNz5N6!9Nyvr9 y0QNnvNwv tyNz \n"
            "w964N6!9N5vzxys690,N.vN2z5u-\n"
            "3vNz Nr Ny64v,N.vNt644!5ztr vNz \n"
            " 6N6 yv90,Nr5uNz Nsvt64v0N\n"
            " yvN7967v9 BN6wNr33QN-m63 rz9v"
        )
        self._btn(brow, "example input",
                  lambda: (self._cc_in.delete("1.0", "end"),
                           self._cc_in.insert("1.0", _CC_EXAMPLE),
                           self._cc_run()),
                  bg=COLORS["accent_dim"], fg=COLORS["subtext"],
                  padx=10, pady=7, hover_bg=COLORS["surface_hover"]
                  ).pack(side="left", padx=(8, 0))
        self._cc_hack_btn = self._btn(brow, "Auto Decrypt",
                                      self._cc_hack_start,
                                      bg=COLORS["surface2"], fg=COLORS["green"],
                                      padx=18, pady=7,
                                      hover_bg=COLORS["surface2_hover"])
        self._cc_hack_btn.pack(side="left", padx=(8, 0))
        self._cc_hack_hint = tk.Label(brow, text="", bg=COLORS["panel_bg"],
                                      fg=COLORS["subtext"], font=self.font_small)
        self._cc_hack_hint.pack(side="left", padx=(4, 0))
        self._cc_status_lbl = tk.Label(brow, textvariable=self._cc_status,
                                       bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                                       font=self.font_label)
        self._cc_status_lbl.pack(side="left", padx=(10, 0))

        # ── Divider ───────────────────────────────────────────────────────────
        tk.Frame(outer, height=1, bg=COLORS["border"]
                 ).grid(row=6, column=0, sticky="ew", pady=(14, 0))

        # ── Side-by-side INPUT / OUTPUT ───────────────────────────────────────
        io_frame = tk.Frame(outer, bg=COLORS["panel_bg"])
        io_frame.grid(row=7, column=0, sticky="nsew", pady=(14, 0))
        outer.grid_rowconfigure(7, weight=1)
        io_frame.grid_columnconfigure(0, weight=1)
        io_frame.grid_columnconfigure(1, weight=1)
        io_frame.grid_rowconfigure(1, weight=1)

        inp_hdr = tk.Frame(io_frame, bg=COLORS["panel_bg"])
        inp_hdr.grid(row=0, column=0, sticky="ew", pady=(0, 4))
        tk.Label(inp_hdr, text="INPUT", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w").pack(side="left")
        self._cc_len_lbl = tk.Label(inp_hdr, text="", bg=COLORS["panel_bg"],
                                    fg=COLORS["subtext"], font=self.font_small)
        self._cc_len_lbl.pack(side="left", padx=(8, 0))

        tk.Label(io_frame, text="OUTPUT", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w"
                 ).grid(row=0, column=1, sticky="w", padx=(12, 0), pady=(0, 4))

        inf, self._cc_in = self._make_textbox(io_frame, 12)
        inf.grid(row=1, column=0, sticky="nsew")
        self._cc_in.bind("<KeyRelease>", lambda e: self._cc_run())

        outf, self._cc_out = self._make_textbox(io_frame, 12, editable=False,
                                                fg=COLORS["green"])
        outf.grid(row=1, column=1, sticky="nsew", padx=(12, 0))

        self._cc_update_eff()

    # ── Caesar helpers ────────────────────────────────────────────────────────

    def _cc_effective_symbols(self) -> str:
        raw = self._cc_sym.get("1.0", "end-1c")
        s = _dedup(raw)
        if not self._cc_case_var.get():
            s = _dedup(s.upper())
        return s

    def _cc_update_eff(self):
        eff = self._cc_effective_symbols()
        n = len(eff)
        self._cc_eff_lbl.config(text=eff if eff else "(empty)")
        self._cc_cnt_lbl.config(text=f"({n} chars)")
        hint = f"integer, 0 – {n - 1}" if n > 0 else "no symbols defined"
        self._cc_key_hint.config(text=f"({hint})")
        # Clamp spinbox range to valid key range
        limit = max(n - 1, 0)
        self._cc_key_spin.config(to=limit)
        cur = self._cc_key_var.get()
        if cur.isdigit() and n > 0 and int(cur) >= n:
            self._cc_key_var.set(str(limit))

    def _cc_sym_changed(self):
        raw = self._cc_sym.get("1.0", "end-1c")
        deduped = _dedup(raw)
        if deduped != raw:
            self._cc_sym.delete("1.0", "end")
            self._cc_sym.insert("1.0", deduped)
        self._cc_update_eff()
        self._cc_run()

    def _cc_add_symbols(self, chars):
        current = self._cc_sym.get("1.0", "end-1c")
        merged = _dedup(current + chars)
        self._cc_sym.delete("1.0", "end")
        self._cc_sym.insert("1.0", merged)
        self._cc_update_eff()
        self._cc_run()

    def _cc_key_validate(self, value):
        return value == "" or value.isdigit()

    def _cc_set_mode(self, mode):
        self._cc_mode.set(mode)
        self._cc_refresh_toggle()
        self._cc_run()

    def _cc_refresh_toggle(self):
        enc = self._cc_mode.get() == "encrypt"
        self._cc_enc_lbl.config(bg=COLORS["accent"]   if enc     else COLORS["surface2"],
                                 fg=COLORS["bg"]       if enc     else COLORS["subtext"])
        self._cc_dec_lbl.config(bg=COLORS["accent"]   if not enc else COLORS["surface2"],
                                 fg=COLORS["bg"]       if not enc else COLORS["subtext"])

    def _cc_warn(self, msg):
        self._cc_status.set(msg)
        self._cc_status_lbl.config(fg=COLORS["red"])

    def _cc_run(self):
        msg = self._cc_in.get("1.0", "end-1c")
        n = len(msg)
        self._cc_len_lbl.config(text=f"({n}자)" if n > 0 else "")
        if not msg:
            self._write_output(self._cc_out, "")
            self._cc_status.set("")
            return
        key_s = self._cc_key_var.get()
        if not key_s:
            self._cc_warn("⚠  Enter a key value.")
            return
        key = int(key_s)
        sym = self._cc_effective_symbols()
        if not sym:
            self._cc_warn("⚠  SYMBOLS is empty.")
            return
        n = len(sym)
        if not (0 <= key < n):
            self._cc_warn(f"⚠  Key must be 0 – {n - 1}.")
            return
        result = caesar_translate(msg, key, self._cc_mode.get(),
                                  sym, self._cc_case_var.get())
        self._write_output(self._cc_out, result)
        self._cc_status.set("")
        self._cc_status_lbl.config(fg=COLORS["subtext"])

    def _cc_clear(self):
        if self._cc_hack_running:
            self._cc_hack_running = False
            self._cc_hack_btn.config(text="Auto Decrypt")
            self._cc_hack_hint.config(text="")
        self._cc_in.delete("1.0", "end")
        self._cc_len_lbl.config(text="")
        self._write_output(self._cc_out, "")
        self._cc_status.set("")
        self._cc_status_lbl.config(fg=COLORS["subtext"])

    def _cc_hack_start(self):
        msg = self._cc_in.get("1.0", "end-1c")
        if not msg:
            self._cc_warn("⚠  INPUT에 텍스트를 입력하세요.")
            return
        if self._cc_hack_running:
            self._cc_hack_running = False
            self._cc_hack_btn.config(text="Auto Decrypt")
            self._cc_hack_hint.config(text="")
            self._cc_status.set("")
            self._cc_status_lbl.config(fg=COLORS["subtext"])
            return
        sym = self._cc_effective_symbols()
        if not sym:
            self._cc_warn("⚠  SYMBOLS is empty.")
            return
        cur = self._cc_key_var.get()
        offset = 0 if self._cc_mode.get() == "encrypt" else 1
        start = (int(cur) + offset) if cur.isdigit() else 0
        max_key = len(sym) - 1
        if start > max_key:
            start = 0
        self._cc_hack_key = start
        self._cc_hack_running = True
        self._cc_hack_btn.config(text="진행 중...")
        self._cc_hack_hint.config(text="다시 누르면 중단")
        self._cc_status.set("")
        self._cc_status_lbl.config(fg=COLORS["subtext"])
        self._cc_mode.set("decrypt")
        self._cc_refresh_toggle()
        self.after(1, self._cc_hack_step)

    def _cc_hack_step(self):
        if not self._cc_hack_running:
            return
        sym = self._cc_effective_symbols()
        max_key = len(sym) - 1 if sym else 0
        key = self._cc_hack_key
        if key > max_key:
            self._cc_hack_running = False
            self._cc_hack_btn.config(text="Auto Decrypt")
            self._cc_hack_hint.config(text="")
            self._cc_status.set("탐색 완료")
            return
        msg = self._cc_in.get("1.0", "end-1c")
        self._cc_key_var.set(str(key))
        result = caesar_translate(msg, key, "decrypt", sym, self._cc_case_var.get())
        self._write_output(self._cc_out, result)
        self._cc_status.set(f"key = {key}")
        self._cc_hack_key += 1
        self.after(2000, self._cc_hack_step)

    def _cc_reset_symbols(self):
        self._cc_sym.delete("1.0", "end")
        self._cc_sym.insert("1.0", DEFAULT_SYMBOLS)
        self._cc_key_var.set("13")
        self._cc_case_var.set(True)
        self._cc_update_eff()
        self._cc_run()

    def _cc_historical(self):
        self._cc_sym.delete("1.0", "end")
        self._cc_sym.insert("1.0", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        self._cc_key_var.set("3")
        self._cc_case_var.set(False)
        self._cc_update_eff()
        self._cc_run()


    # ── Transposition Cipher panel ────────────────────────────────────────────

    def _build_transposition_panel(self, parent, cipher):
        parent.grid_rowconfigure(0, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        outer = tk.Frame(parent, bg=COLORS["panel_bg"])
        outer.grid(row=0, column=0, sticky="nsew", padx=32, pady=28)
        outer.grid_columnconfigure(0, weight=1)
        outer.grid_rowconfigure(5, weight=1)

        # Title
        tk.Label(outer, text=cipher["name"], bg=COLORS["panel_bg"],
                 fg=COLORS["text"], font=self.font_title, anchor="w"
                 ).grid(row=0, column=0, sticky="w")
        tk.Label(outer, text=cipher["description"], bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_label, anchor="w",
                 justify="left", wraplength=720
                 ).grid(row=1, column=0, sticky="w", pady=(4, 0))

        # ── Mode + Key ────────────────────────────────────────────────────────
        ctrl = tk.Frame(outer, bg=COLORS["panel_bg"])
        ctrl.grid(row=2, column=0, sticky="w", pady=(16, 0))

        tk.Label(ctrl, text="Mode:", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_label).pack(side="left", padx=(0, 8))

        self._tp_mode = tk.StringVar(value="encrypt")
        tog = tk.Frame(ctrl, bg=COLORS["surface2"])
        tog.pack(side="left")
        self._tp_enc_lbl = tk.Label(tog, text="Encrypt", font=self.font_label,
                                    padx=16, pady=6, cursor="hand2")
        self._tp_dec_lbl = tk.Label(tog, text="Decrypt", font=self.font_label,
                                    padx=16, pady=6, cursor="hand2")
        self._tp_enc_lbl.pack(side="left")
        self._tp_dec_lbl.pack(side="left")
        self._tp_enc_lbl.bind("<Button-1>", lambda e: self._tp_set_mode("encrypt"))
        self._tp_dec_lbl.bind("<Button-1>", lambda e: self._tp_set_mode("decrypt"))
        self._tp_refresh_toggle()

        tk.Label(ctrl, text="Key:", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_label).pack(side="left", padx=(24, 8))

        vcmd = (self.register(self._tp_key_validate), "%P")
        self._tp_key_var = tk.StringVar(value="2")
        self._tp_key_spin = tk.Spinbox(ctrl, from_=2, to=2,
                                       textvariable=self._tp_key_var, width=5,
                                       validate="key", validatecommand=vcmd,
                                       bg=COLORS["surface"], fg=COLORS["text"],
                                       insertbackground=COLORS["accent"],
                                       buttonbackground=COLORS["surface2"],
                                       font=self.font_mono, relief="flat",
                                       highlightthickness=1,
                                       highlightbackground=COLORS["border"],
                                       command=self._tp_run)
        self._tp_key_spin.pack(side="left")
        self._tp_key_spin.bind("<KeyRelease>", lambda e: self._tp_run())

        self._tp_key_hint = tk.Label(ctrl, text="(enter a message first)",
                                     bg=COLORS["panel_bg"],
                                     fg=COLORS["subtext"], font=self.font_small)
        self._tp_key_hint.pack(side="left", padx=(10, 0))

        # ── Button row ────────────────────────────────────────────────────────
        brow = tk.Frame(outer, bg=COLORS["panel_bg"])
        brow.grid(row=3, column=0, sticky="w", pady=(14, 0))

        self._tp_status = tk.StringVar()
        self._tp_hack_running = False
        self._tp_hack_key = 2
        self._tp_example_idx = 0
        _TP_EXAMPLES = [
            "H cb  irhdeuousBdi   prrtyevdgp nir  eerit eatoreechadihf paken ge b te dih aoa.da tts tn",
            "A b  drottthawa nwar eci t nlel ktShw leec,hheat .na  e soogmah a  ateniAcgakh dmnor  ",
            "Bmmsrl dpnaua!toeboo'ktn uknrwos. yaregonr w nd,tu  oiady hgtRwt   A hhanhhasthtev  e t e  eo",
            "AaKoosoeDe5 b5sn ma reno ora'lhlrrceey e  enlh na  indeit n uhoretrm au ieu v er Ne2 gmanw,forwnlbsya apor tE.no euarisfatt  e mealefedhsppmgAnlnoe(c -or)alat r lw o eb  nglom,Ain one dtes ilhetcdba. t tg eturmudg,tfl1e1 v  nitiaicynhrCsaemie-sp ncgHt nie cetrgmnoa yc r,ieaa  toesa- e a0m82e1w shcnth  ekh gaecnpeutaaieetgn iodhso d ro hAe snrsfcegrt NCsLc b17m8aEheideikfr aBercaeu thllnrshicwsg etriebruaisss  d iorr.",
            "I rc ascwuiluhnviwuetnh,osgaa ice tipeeeee slnatsfietgi tittynecenisl. e fo f fnc isltn sn o a yrs sd onisli ,l erglei trhfmwfrogotn,l  stcofiit.aea  wesn,lnc ee w,l eIh eeehoer ros  iol er snh nl oahsts  ilasvih  tvfeh rtira id thatnie.im ei-dlmf i  thszonsisehroe, aiehcdsanahiec  gv gyedsB affcahiecesd d lee   onsdihsoc nin cethiTitx  eRneahgin r e teom fbiotd  n  ntacscwevhtdhnhpiwru",
        ]
        def _tp_load_example():
            n = len(_TP_EXAMPLES)
            idx = self._tp_example_idx % n
            text = _TP_EXAMPLES[idx]
            self._tp_in.delete("1.0", "end")
            self._tp_in.insert("1.0", text)
            self._tp_input_changed()  # resets example_idx to 0
            self._tp_example_idx = idx + 1
            self._tp_example_btn.config(text=f"example {idx + 1}/{n}")
        self._btn(brow, "Clear", self._tp_clear,
                  bg=COLORS["surface2"], fg="#ffffff",
                  hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left")
        self._btn(brow, "Copy Output",
                  self._tp_copy,
                  bg=COLORS["surface"], fg="#ffffff",
                  padx=18, pady=7, hover_bg=COLORS["surface_hover"]
                  ).pack(side="left", padx=(8, 0))
        self._btn(brow, "Load .txt",
                  lambda: self._load_file(self._tp_in, self._tp_input_changed),
                  bg=COLORS["surface2"], fg=COLORS["yellow"],
                  padx=18, pady=7, hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left", padx=(8, 0))
        self._tp_example_btn = self._btn(brow, "example input",
                                          _tp_load_example,
                                          bg=COLORS["accent_dim"], fg=COLORS["subtext"],
                                          padx=10, pady=7, hover_bg=COLORS["surface_hover"])
        self._tp_example_btn.pack(side="left", padx=(8, 0))
        self._tp_hack_btn = self._btn(brow, "Auto Decrypt",
                                      self._tp_hack_start,
                                      bg=COLORS["surface2"], fg=COLORS["green"],
                                      padx=18, pady=7,
                                      hover_bg=COLORS["surface2_hover"])
        self._tp_hack_btn.pack(side="left", padx=(8, 0))
        self._tp_hack_hint = tk.Label(brow, text="", bg=COLORS["panel_bg"],
                                      fg=COLORS["subtext"], font=self.font_small)
        self._tp_hack_hint.pack(side="left", padx=(4, 0))
        self._tp_status_lbl = tk.Label(brow, textvariable=self._tp_status,
                                       bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                                       font=self.font_label)
        self._tp_status_lbl.pack(side="left", padx=(10, 0))

        # ── Divider ───────────────────────────────────────────────────────────
        tk.Frame(outer, height=1, bg=COLORS["border"]
                 ).grid(row=4, column=0, sticky="ew", pady=(14, 0))

        # ── Side-by-side INPUT / OUTPUT ───────────────────────────────────────
        io_frame = tk.Frame(outer, bg=COLORS["panel_bg"])
        io_frame.grid(row=5, column=0, sticky="nsew", pady=(14, 0))
        io_frame.grid_columnconfigure(0, weight=1)
        io_frame.grid_columnconfigure(1, weight=1)
        io_frame.grid_rowconfigure(1, weight=1)

        inp_hdr = tk.Frame(io_frame, bg=COLORS["panel_bg"])
        inp_hdr.grid(row=0, column=0, sticky="ew", pady=(0, 4))
        tk.Label(inp_hdr, text="INPUT", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w").pack(side="left")
        self._tp_len_lbl = tk.Label(inp_hdr, text="", bg=COLORS["panel_bg"],
                                    fg=COLORS["subtext"], font=self.font_small)
        self._tp_len_lbl.pack(side="left", padx=(8, 0))

        out_hdr = tk.Frame(io_frame, bg=COLORS["panel_bg"])
        out_hdr.grid(row=0, column=1, sticky="ew", padx=(12, 0), pady=(0, 4))
        tk.Label(out_hdr, text="OUTPUT", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w").pack(side="left")
        tk.Label(out_hdr,
                 text='  —  끝의 "|"는 맨 오른쪽 공백을 표시합니다',
                 bg=COLORS["panel_bg"], fg=COLORS["text"],
                 font=self.font_small, anchor="w").pack(side="left")

        inf, self._tp_in = self._make_textbox(io_frame, 12)
        inf.grid(row=1, column=0, sticky="nsew")
        self._tp_in.bind("<KeyRelease>", lambda e: self._tp_input_changed())

        outf, self._tp_out = self._make_textbox(io_frame, 12, editable=False,
                                                fg=COLORS["green"])
        outf.grid(row=1, column=1, sticky="nsew", padx=(12, 0))

        self._tp_raw = ""

    # ── Transposition helpers ─────────────────────────────────────────────────

    def _tp_key_validate(self, value):
        return value == "" or value.isdigit()

    def _tp_set_mode(self, mode):
        self._tp_mode.set(mode)
        self._tp_refresh_toggle()
        self._tp_run()

    def _tp_refresh_toggle(self):
        enc = self._tp_mode.get() == "encrypt"
        self._tp_enc_lbl.config(bg=COLORS["accent"]   if enc     else COLORS["surface2"],
                                 fg=COLORS["bg"]       if enc     else COLORS["subtext"])
        self._tp_dec_lbl.config(bg=COLORS["accent"]   if not enc else COLORS["surface2"],
                                 fg=COLORS["bg"]       if not enc else COLORS["subtext"])

    def _tp_hack_start(self):
        msg = self._tp_in.get("1.0", "end-1c")
        if not msg:
            self._tp_warn("⚠  INPUT에 텍스트를 입력하세요.")
            return
        if self._tp_hack_running:
            self._tp_hack_running = False
            self._tp_hack_btn.config(text="Auto Decrypt")
            self._tp_hack_hint.config(text="")
            self._tp_status.set("")
            self._tp_status_lbl.config(fg=COLORS["subtext"])
            return
        cur = self._tp_key_var.get()
        offset = 0 if self._tp_mode.get() == "encrypt" else 1
        start = (int(cur) + offset) if cur.isdigit() else 2
        self._tp_hack_key = max(start, 2)
        self._tp_hack_running = True
        self._tp_hack_btn.config(text="진행 중...")
        self._tp_hack_hint.config(text="다시 누르면 중단")
        self._tp_status.set("")
        self._tp_status_lbl.config(fg=COLORS["subtext"])
        self._tp_mode.set("decrypt")
        self._tp_refresh_toggle()
        self.after(1, self._tp_hack_step)

    def _tp_hack_step(self):
        if not self._tp_hack_running:
            return
        msg = self._tp_in.get("1.0", "end-1c")
        if not msg:
            self._tp_hack_running = False
            self._tp_hack_btn.config(text="Auto Decrypt")
            self._tp_hack_hint.config(text="")
            return
        max_key = len(msg) // 2
        key = self._tp_hack_key
        if key > max_key:
            self._tp_hack_running = False
            self._tp_hack_btn.config(text="Auto Decrypt")
            self._tp_hack_hint.config(text="")
            self._tp_warn("⚠  해독 가능한 키를 찾지 못했습니다.")
            return
        self._tp_key_var.set(str(key))
        decrypted = tp_decrypt(key, msg)
        if detectEnglish.isEnglish(decrypted):
            self._tp_hack_running = False
            self._tp_hack_key = key + 1
            self._tp_hack_btn.config(text="Auto Decrypt")
            self._tp_hack_hint.config(text="")
            self._tp_key_var.set(str(key))
            self._tp_set_mode("decrypt")
            self._tp_raw = decrypted
            self._write_output(self._tp_out, decrypted + "|")
            self._tp_status.set(f"✓  key = {key}")
            self._tp_status_lbl.config(fg=COLORS["green"])
        else:
            self._tp_hack_key += 1
            self.after(1, self._tp_hack_step)

    def _tp_input_changed(self):
        self._tp_example_btn.config(text="example input")
        self._tp_example_idx = 0
        if self._tp_hack_running:
            self._tp_hack_running = False
            self._tp_hack_btn.config(text="Auto Decrypt")
            self._tp_hack_hint.config(text="")
        msg = self._tp_in.get("1.0", "end-1c")
        n = len(msg)
        self._tp_len_lbl.config(text=f"({n}자)" if n > 0 else "")
        if n >= 4:
            max_key = n // 2
            self._tp_key_spin.config(to=max_key)
            self._tp_key_hint.config(text=f"(valid: 2 – {max_key})",
                                     fg=COLORS["subtext"])
            cur = self._tp_key_var.get()
            if cur.isdigit() and int(cur) > max_key:
                self._tp_key_var.set(str(max_key))
        else:
            self._tp_key_spin.config(to=2)
            hint = "(enter a message first)" if n == 0 else "(message too short)"
            self._tp_key_hint.config(text=hint, fg=COLORS["subtext"])
        self._tp_run()

    def _tp_warn(self, msg):
        self._tp_status.set(msg)
        self._tp_status_lbl.config(fg=COLORS["red"])

    def _tp_run(self):
        msg = self._tp_in.get("1.0", "end-1c")
        if not msg:
            self._tp_raw = ""
            self._write_output(self._tp_out, "")
            self._tp_status.set("")
            return
        key_s = self._tp_key_var.get()
        if not key_s or not key_s.isdigit():
            self._tp_warn("⚠  Enter a key value.")
            return
        key = int(key_s)
        if key < 2:
            self._tp_warn("⚠  Key must be at least 2.")
            return
        n = len(msg)
        if n < 4:
            self._tp_warn("⚠  Message is too short (need at least 4 characters).")
            return
        if key > n // 2:
            self._tp_warn(f"⚠  Key must be 2 – {n // 2} for this message length.")
            return
        if self._tp_mode.get() == "encrypt":
            result = tp_encrypt(key, msg)
        else:
            result = tp_decrypt(key, msg)
        self._tp_raw = result
        self._write_output(self._tp_out, result + "|")
        self._tp_status.set("")
        self._tp_status_lbl.config(fg=COLORS["subtext"])

    def _tp_clear(self):
        if self._tp_hack_running:
            self._tp_hack_running = False
            self._tp_hack_btn.config(text="Auto Decrypt")
            self._tp_hack_hint.config(text="")
        self._tp_example_btn.config(text="example input")
        self._tp_example_idx = 0
        self._tp_in.delete("1.0", "end")
        self._tp_raw = ""
        self._write_output(self._tp_out, "")
        self._tp_status.set("")
        self._tp_status_lbl.config(fg=COLORS["subtext"])
        self._tp_key_spin.config(to=2)
        self._tp_key_hint.config(text="(enter a message first)", fg=COLORS["subtext"])

    def _tp_copy(self):
        if not self._tp_raw:
            self._tp_status.set("Nothing to copy.")
            return
        pyperclip.copy(self._tp_raw)
        self._tp_status.set("Copied!")
        self.after(2000, lambda: self._tp_status.set(""))


    # ── Affine Cipher panel ───────────────────────────────────────────────────────

    def _build_affine_panel(self, parent, cipher):
        parent.grid_rowconfigure(0, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        outer = tk.Frame(parent, bg=COLORS["panel_bg"])
        outer.grid(row=0, column=0, sticky="nsew", padx=32, pady=28)
        outer.grid_columnconfigure(0, weight=1)
        outer.grid_rowconfigure(7, weight=1)

        # ── Title ─────────────────────────────────────────────────────────────
        tk.Label(outer, text=cipher["name"], bg=COLORS["panel_bg"],
                 fg=COLORS["text"], font=self.font_title, anchor="w"
                 ).grid(row=0, column=0, sticky="w")
        tk.Label(outer, text=cipher["description"], bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_label, anchor="w",
                 justify="left", wraplength=720
                 ).grid(row=1, column=0, sticky="w", pady=(4, 0))

        # ── Mode + Key A + Key B + buttons ────────────────────────────────────
        ctrl = tk.Frame(outer, bg=COLORS["panel_bg"])
        ctrl.grid(row=2, column=0, sticky="w", pady=(16, 0))

        tk.Label(ctrl, text="Mode:", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_label).pack(side="left", padx=(0, 8))

        self._af_mode = tk.StringVar(value="encrypt")
        tog = tk.Frame(ctrl, bg=COLORS["surface2"])
        tog.pack(side="left")
        self._af_enc_lbl = tk.Label(tog, text="Encrypt", font=self.font_label,
                                    padx=16, pady=6, cursor="hand2")
        self._af_dec_lbl = tk.Label(tog, text="Decrypt", font=self.font_label,
                                    padx=16, pady=6, cursor="hand2")
        self._af_enc_lbl.pack(side="left")
        self._af_dec_lbl.pack(side="left")
        self._af_enc_lbl.bind("<Button-1>", lambda e: self._af_set_mode("encrypt"))
        self._af_dec_lbl.bind("<Button-1>", lambda e: self._af_set_mode("decrypt"))
        self._af_refresh_toggle()

        # Key A
        tk.Label(ctrl, text="Key A:", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_label).pack(side="left", padx=(24, 8))
        vcmd_a = (self.register(self._af_key_validate), "%P")
        self._af_key_a_var = tk.StringVar(value="5")
        self._af_key_a_spin = tk.Spinbox(ctrl, from_=1, to=65,
                                         textvariable=self._af_key_a_var, width=5,
                                         validate="key", validatecommand=vcmd_a,
                                         bg=COLORS["surface"], fg=COLORS["text"],
                                         insertbackground=COLORS["accent"],
                                         buttonbackground=COLORS["surface2"],
                                         font=self.font_mono, relief="flat",
                                         highlightthickness=1,
                                         highlightbackground=COLORS["border"],
                                         command=self._af_run)
        self._af_key_a_spin.pack(side="left")
        self._af_key_a_spin.bind("<KeyRelease>", lambda e: self._af_run())

        self._af_gcd_hint = tk.Label(ctrl, text="", bg=COLORS["panel_bg"],
                                     fg=COLORS["subtext"], font=self.font_small)
        self._af_gcd_hint.pack(side="left", padx=(6, 0))

        # Key B
        tk.Label(ctrl, text="Key B:", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_label).pack(side="left", padx=(16, 8))
        vcmd_b = (self.register(self._af_key_validate), "%P")
        self._af_key_b_var = tk.StringVar(value="8")
        self._af_key_b_spin = tk.Spinbox(ctrl, from_=0, to=65,
                                         textvariable=self._af_key_b_var, width=5,
                                         validate="key", validatecommand=vcmd_b,
                                         bg=COLORS["surface"], fg=COLORS["text"],
                                         insertbackground=COLORS["accent"],
                                         buttonbackground=COLORS["surface2"],
                                         font=self.font_mono, relief="flat",
                                         highlightthickness=1,
                                         highlightbackground=COLORS["border"],
                                         command=self._af_run)
        self._af_key_b_spin.pack(side="left")
        self._af_key_b_spin.bind("<KeyRelease>", lambda e: self._af_run())

        self._af_key_b_hint = tk.Label(ctrl, text="", bg=COLORS["panel_bg"],
                                       fg=COLORS["subtext"], font=self.font_small)
        self._af_key_b_hint.pack(side="left", padx=(6, 0))

        # Random Key + Default buttons
        tk.Frame(ctrl, width=16, bg=COLORS["panel_bg"]).pack(side="left")
        self._btn(ctrl, "Random Key", self._af_random_key,
                  bg=COLORS["surface2"], fg="#ffffff", font=self.font_label,
                  padx=12, pady=5, hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left")
        self._btn(ctrl, "Default", self._af_reset,
                  bg=COLORS["surface2"], fg="#ffffff", font=self.font_label,
                  padx=12, pady=5, hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left", padx=(8, 0))

        # ── SYMBOLS ───────────────────────────────────────────────────────────
        self._sec_label(outer, 3, "SYMBOLS", pady_top=14)

        sym_container = tk.Frame(outer, bg=COLORS["panel_bg"])
        sym_container.grid(row=4, column=0, sticky="ew", pady=(6, 0))
        sym_container.grid_columnconfigure(0, weight=1)

        left_col = tk.Frame(sym_container, bg=COLORS["panel_bg"])
        left_col.grid(row=0, column=0, sticky="ew")
        left_col.grid_columnconfigure(0, weight=1)

        sym_frame = tk.Frame(left_col, bg=COLORS["surface"], highlightthickness=1,
                             highlightbackground=COLORS["border"])
        sym_frame.grid(row=0, column=0, sticky="ew")
        self._af_sym = tk.Text(sym_frame, height=2, bg=COLORS["surface"],
                               fg=COLORS["text"], insertbackground=COLORS["accent"],
                               font=self.font_mono, relief="flat",
                               padx=12, pady=8, wrap="char", undo=True)
        self._af_sym.pack(fill="x")
        self._af_sym.insert("1.0", DEFAULT_SYMBOLS)
        self._af_sym.bind("<KeyRelease>", lambda e: self._af_sym_changed())

        eff_outer = tk.Frame(left_col, bg=COLORS["surface"], highlightthickness=1,
                             highlightbackground=COLORS["border"])
        eff_outer.grid(row=1, column=0, sticky="ew", pady=(6, 0))

        eff_hdr = tk.Frame(eff_outer, bg=COLORS["surface"])
        eff_hdr.pack(fill="x", padx=12, pady=(8, 2))
        tk.Label(eff_hdr, text="Effective SYMBOLS", bg=COLORS["surface"],
                 fg=COLORS["subtext"], font=self.font_small).pack(side="left")
        self._af_cnt_lbl = tk.Label(eff_hdr, text="", bg=COLORS["surface"],
                                    fg=COLORS["subtext"], font=self.font_small)
        self._af_cnt_lbl.pack(side="left", padx=(8, 0))

        self._af_eff_lbl = tk.Label(eff_outer, text="", bg=COLORS["surface"],
                                    fg=COLORS["accent"], font=self.font_mono,
                                    anchor="w", justify="left", wraplength=500,
                                    padx=12, pady=8)
        self._af_eff_lbl.pack(fill="x", anchor="w")

        btn_col = tk.Frame(sym_container, bg=COLORS["panel_bg"])
        btn_col.grid(row=0, column=1, sticky="ns", padx=(10, 0))

        for lbl, chars in [("A–Z", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
                            ("a–z", "abcdefghijklmnopqrstuvwxyz"),
                            ("0–9", "0123456789")]:
            self._btn(btn_col, lbl, lambda ch=chars: self._af_add_symbols(ch),
                      bg=COLORS["surface2"], fg="#ffffff", font=self.font_label,
                      padx=12, pady=5, hover_bg=COLORS["surface2_hover"]
                      ).pack(fill="x", pady=(0, 4))

        self._af_case_var = tk.BooleanVar(value=True)
        tk.Checkbutton(btn_col, text="Case sensitive",
                       variable=self._af_case_var,
                       bg=COLORS["panel_bg"], fg=COLORS["text"],
                       activebackground=COLORS["panel_bg"],
                       activeforeground=COLORS["text"],
                       selectcolor=COLORS["surface2"],
                       font=self.font_label,
                       command=self._af_sym_changed).pack(anchor="w", pady=(2, 0))

        # ── Button row ────────────────────────────────────────────────────────
        brow = tk.Frame(outer, bg=COLORS["panel_bg"])
        brow.grid(row=5, column=0, sticky="w", pady=(14, 0))

        self._af_status = tk.StringVar()
        self._af_hack_running = False
        self._af_hack_pairs = []
        self._af_hack_idx = 0
        self._btn(brow, "Clear", self._af_clear,
                  bg=COLORS["surface2"], fg="#ffffff",
                  hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left")
        self._btn(brow, "Copy Output",
                  lambda: self._do_copy(self._af_out, self._af_status),
                  bg=COLORS["surface"], fg="#ffffff",
                  padx=18, pady=7, hover_bg=COLORS["surface_hover"]
                  ).pack(side="left", padx=(8, 0))
        self._btn(brow, "Load .txt",
                  lambda: self._load_file(self._af_in, self._af_run),
                  bg=COLORS["surface2"], fg=COLORS["yellow"],
                  padx=18, pady=7, hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left", padx=(8, 0))
        _AF_EXAMPLE = (
            '"5QG9ol3La6QI93!xQxaia6faQL9QdaQG1!!axQARLa!!AuaRLQADQALQG93!xQxaGaAfaQ1QX3o1RQARL9Qda!AafARuQLX1LQALQI1iQX3o1RN"Q-5!1RQP36ARu'
        )
        self._btn(brow, "example input",
                  lambda: (self._af_in.delete("1.0", "end"),
                           self._af_in.insert("1.0", _AF_EXAMPLE),
                           self._af_run()),
                  bg=COLORS["accent_dim"], fg=COLORS["subtext"],
                  padx=10, pady=7, hover_bg=COLORS["surface_hover"]
                  ).pack(side="left", padx=(8, 0))
        self._af_hack_btn = self._btn(brow, "Auto Decrypt",
                                      self._af_hack_start,
                                      bg=COLORS["surface2"], fg=COLORS["green"],
                                      padx=18, pady=7,
                                      hover_bg=COLORS["surface2_hover"])
        self._af_hack_btn.pack(side="left", padx=(8, 0))
        self._af_hack_hint = tk.Label(brow, text="", bg=COLORS["panel_bg"],
                                      fg=COLORS["subtext"], font=self.font_small)
        self._af_hack_hint.pack(side="left", padx=(4, 0))
        self._af_status_lbl = tk.Label(brow, textvariable=self._af_status,
                                       bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                                       font=self.font_label)
        self._af_status_lbl.pack(side="left", padx=(10, 0))

        # ── Divider ───────────────────────────────────────────────────────────
        tk.Frame(outer, height=1, bg=COLORS["border"]
                 ).grid(row=6, column=0, sticky="ew", pady=(14, 0))

        # ── Side-by-side INPUT / OUTPUT ───────────────────────────────────────
        io_frame = tk.Frame(outer, bg=COLORS["panel_bg"])
        io_frame.grid(row=7, column=0, sticky="nsew", pady=(14, 0))
        io_frame.grid_columnconfigure(0, weight=1)
        io_frame.grid_columnconfigure(1, weight=1)
        io_frame.grid_rowconfigure(1, weight=1)

        inp_hdr = tk.Frame(io_frame, bg=COLORS["panel_bg"])
        inp_hdr.grid(row=0, column=0, sticky="ew", pady=(0, 4))
        tk.Label(inp_hdr, text="INPUT", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w").pack(side="left")
        self._af_len_lbl = tk.Label(inp_hdr, text="", bg=COLORS["panel_bg"],
                                    fg=COLORS["subtext"], font=self.font_small)
        self._af_len_lbl.pack(side="left", padx=(8, 0))

        tk.Label(io_frame, text="OUTPUT", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w"
                 ).grid(row=0, column=1, sticky="w", padx=(12, 0), pady=(0, 4))

        inf, self._af_in = self._make_textbox(io_frame, 12)
        inf.grid(row=1, column=0, sticky="nsew")
        self._af_in.bind("<KeyRelease>", lambda e: self._af_run())

        outf, self._af_out = self._make_textbox(io_frame, 12, editable=False,
                                                fg=COLORS["green"])
        outf.grid(row=1, column=1, sticky="nsew", padx=(12, 0))

        self._af_update_eff()

    # ── Affine helpers ────────────────────────────────────────────────────────

    def _af_effective_symbols(self) -> str:
        raw = self._af_sym.get("1.0", "end-1c")
        s = _dedup(raw)
        if not self._af_case_var.get():
            s = _dedup(s.upper())
        return s

    def _af_update_eff(self):
        eff = self._af_effective_symbols()
        n = len(eff)
        self._af_eff_lbl.config(text=eff if eff else "(empty)")
        self._af_cnt_lbl.config(text=f"({n} chars)")
        limit_a = max(n - 1, 1)
        self._af_key_a_spin.config(to=limit_a)
        limit_b = max(n - 1, 0)
        self._af_key_b_spin.config(to=limit_b)
        cur_a = self._af_key_a_var.get()
        if cur_a.isdigit() and n > 0 and int(cur_a) >= n:
            self._af_key_a_var.set(str(limit_a))
        cur_b = self._af_key_b_var.get()
        if cur_b.isdigit() and n > 0 and int(cur_b) >= n:
            self._af_key_b_var.set(str(limit_b))
        self._af_key_b_hint.config(text=f"(0 – {max(n - 1, 0)})")
        self._af_update_gcd_hint()

    def _af_update_gcd_hint(self):
        sym = self._af_effective_symbols()
        n = len(sym)
        cur_a = self._af_key_a_var.get()
        if cur_a.isdigit() and n > 0:
            a = int(cur_a)
            if 1 <= a < n:
                g = gcd(a, n)
                if g == 1:
                    self._af_gcd_hint.config(text="✓ coprime", fg=COLORS["green"])
                else:
                    self._af_gcd_hint.config(text=f"gcd={g}", fg=COLORS["red"])
            else:
                self._af_gcd_hint.config(text="", fg=COLORS["subtext"])
        else:
            self._af_gcd_hint.config(text="", fg=COLORS["subtext"])

    def _af_sym_changed(self):
        raw = self._af_sym.get("1.0", "end-1c")
        deduped = _dedup(raw)
        if deduped != raw:
            self._af_sym.delete("1.0", "end")
            self._af_sym.insert("1.0", deduped)
        self._af_update_eff()
        self._af_run()

    def _af_add_symbols(self, chars):
        current = self._af_sym.get("1.0", "end-1c")
        merged = _dedup(current + chars)
        self._af_sym.delete("1.0", "end")
        self._af_sym.insert("1.0", merged)
        self._af_update_eff()
        self._af_run()

    def _af_key_validate(self, value):
        return value == "" or value.isdigit()

    def _af_set_mode(self, mode):
        self._af_mode.set(mode)
        self._af_refresh_toggle()
        self._af_run()

    def _af_refresh_toggle(self):
        enc = self._af_mode.get() == "encrypt"
        self._af_enc_lbl.config(bg=COLORS["accent"]   if enc     else COLORS["surface2"],
                                 fg=COLORS["bg"]       if enc     else COLORS["subtext"])
        self._af_dec_lbl.config(bg=COLORS["accent"]   if not enc else COLORS["surface2"],
                                 fg=COLORS["bg"]       if not enc else COLORS["subtext"])

    def _af_warn(self, msg):
        self._af_status.set(msg)
        self._af_status_lbl.config(fg=COLORS["red"])

    def _af_run(self):
        msg = self._af_in.get("1.0", "end-1c")
        n_chars = len(msg)
        self._af_len_lbl.config(text=f"({n_chars}자)" if n_chars > 0 else "")
        self._af_update_gcd_hint()
        if not msg:
            self._write_output(self._af_out, "")
            self._af_status.set("")
            self._af_status_lbl.config(fg=COLORS["subtext"])
            return
        key_a_s = self._af_key_a_var.get()
        key_b_s = self._af_key_b_var.get()
        if not key_a_s or not key_b_s:
            self._af_warn("⚠  Enter Key A and Key B values.")
            return
        key_a = int(key_a_s)
        key_b = int(key_b_s)
        sym = self._af_effective_symbols()
        if not sym:
            self._af_warn("⚠  SYMBOLS is empty.")
            return
        n = len(sym)
        if not (1 <= key_a < n):
            self._af_warn(f"⚠  Key A must be 1 – {n - 1}.")
            return
        if not (0 <= key_b < n):
            self._af_warn(f"⚠  Key B must be 0 – {n - 1}.")
            return
        if gcd(key_a, n) != 1:
            self._af_warn(f"⚠  Key A ({key_a}) must be coprime with n={n}.")
            return
        result = affine_translate(msg, key_a, key_b, self._af_mode.get(),
                                  sym, self._af_case_var.get())
        self._write_output(self._af_out, result)
        if self._af_mode.get() == 'encrypt':
            if key_a == 1 and key_b == 0:
                self._af_status.set("ℹ  A=1, B=0: 변환 없음 (항등)")
                self._af_status_lbl.config(fg=COLORS["subtext"])
            elif key_a == 1:
                self._af_status.set("ℹ  Key A=1: Caesar와 동일 (약함)")
                self._af_status_lbl.config(fg=COLORS["subtext"])
            elif key_b == 0:
                self._af_status.set("ℹ  Key B=0: 덧셈 shift 없음 (약함)")
                self._af_status_lbl.config(fg=COLORS["subtext"])
            else:
                self._af_status.set("")
                self._af_status_lbl.config(fg=COLORS["subtext"])
        else:
            self._af_status.set("")
            self._af_status_lbl.config(fg=COLORS["subtext"])

    def _af_clear(self):
        if self._af_hack_running:
            self._af_hack_running = False
            self._af_hack_btn.config(text="Auto Decrypt")
            self._af_hack_hint.config(text="")
        self._af_in.delete("1.0", "end")
        self._af_len_lbl.config(text="")
        self._write_output(self._af_out, "")
        self._af_status.set("")
        self._af_status_lbl.config(fg=COLORS["subtext"])

    def _af_reset(self):
        self._af_sym.delete("1.0", "end")
        self._af_sym.insert("1.0", DEFAULT_SYMBOLS)
        self._af_key_a_var.set("5")
        self._af_key_b_var.set("8")
        self._af_case_var.set(True)
        self._af_update_eff()
        self._af_run()

    def _af_random_key(self):
        sym = self._af_effective_symbols()
        n = len(sym)
        if n < 2:
            self._af_warn("⚠  SYMBOLS too short for a valid key.")
            return
        for _ in range(1000):
            a = random.randint(2, n - 1)
            if gcd(a, n) == 1:
                b = random.randint(1, n - 1)
                self._af_key_a_var.set(str(a))
                self._af_key_b_var.set(str(b))
                self._af_update_eff()
                self._af_run()
                return
        self._af_warn("⚠  No valid random key found.")

    def _af_hack_start(self):
        msg = self._af_in.get("1.0", "end-1c")
        if not msg:
            self._af_warn("⚠  INPUT에 텍스트를 입력하세요.")
            return
        if self._af_hack_running:
            self._af_hack_running = False
            self._af_hack_btn.config(text="Auto Decrypt")
            self._af_hack_hint.config(text="")
            self._af_status.set("")
            self._af_status_lbl.config(fg=COLORS["subtext"])
            return
        sym = self._af_effective_symbols()
        n = len(sym)
        if n < 2:
            self._af_warn("⚠  SYMBOLS too short.")
            return
        valid_a = [a for a in range(1, n) if gcd(a, n) == 1]
        self._af_hack_pairs = [(a, b) for a in valid_a for b in range(n)]
        self._af_hack_idx = 0
        self._af_hack_running = True
        self._af_hack_btn.config(text="진행 중...")
        self._af_hack_hint.config(text="다시 누르면 중단")
        self._af_status.set("")
        self._af_status_lbl.config(fg=COLORS["subtext"])
        self._af_mode.set("decrypt")
        self._af_refresh_toggle()
        self.after(1, self._af_hack_step)

    def _af_hack_step(self):
        if not self._af_hack_running:
            return
        msg = self._af_in.get("1.0", "end-1c")
        sym = self._af_effective_symbols()
        pairs = self._af_hack_pairs
        batch_size = 30
        end = min(self._af_hack_idx + batch_size, len(pairs))
        for i in range(self._af_hack_idx, end):
            a, b = pairs[i]
            decrypted = affine_translate(msg, a, b, "decrypt", sym, self._af_case_var.get())
            if decrypted and detectEnglish.isEnglish(decrypted):
                self._af_hack_running = False
                self._af_hack_btn.config(text="Auto Decrypt")
                self._af_hack_hint.config(text="")
                self._af_key_a_var.set(str(a))
                self._af_key_b_var.set(str(b))
                self._af_update_eff()
                self._write_output(self._af_out, decrypted)
                self._af_status.set(f"✓  Key A={a}, Key B={b}")
                self._af_status_lbl.config(fg=COLORS["green"])
                return
        self._af_hack_idx = end
        if self._af_hack_idx >= len(pairs):
            self._af_hack_running = False
            self._af_hack_btn.config(text="Auto Decrypt")
            self._af_hack_hint.config(text="")
            self._af_warn("⚠  해독 가능한 키를 찾지 못했습니다.")
            return
        self._af_status.set(f"탐색 중... {self._af_hack_idx}/{len(pairs)}")
        self.after(1, self._af_hack_step)


    # ── Simple Substitution Cipher panel ─────────────────────────────────────

    def _build_simplesub_panel(self, parent, cipher):
        parent.grid_rowconfigure(0, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        outer = tk.Frame(parent, bg=COLORS["panel_bg"])
        outer.grid(row=0, column=0, sticky="nsew", padx=32, pady=28)
        outer.grid_columnconfigure(0, weight=1)
        outer.grid_rowconfigure(7, weight=1)

        # ── Title ─────────────────────────────────────────────────────────────
        tk.Label(outer, text="Simple Substitution Cipher", bg=COLORS["panel_bg"],
                 fg=COLORS["text"], font=self.font_title, anchor="w"
                 ).grid(row=0, column=0, sticky="w")
        tk.Label(outer, text=cipher["description"], bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_label, anchor="w",
                 justify="left", wraplength=720
                 ).grid(row=1, column=0, sticky="w", pady=(4, 0))

        # ── Mode + buttons ────────────────────────────────────────────────────
        ctrl = tk.Frame(outer, bg=COLORS["panel_bg"])
        ctrl.grid(row=2, column=0, sticky="w", pady=(16, 0))

        tk.Label(ctrl, text="Mode:", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_label).pack(side="left", padx=(0, 8))

        self._ss_mode = tk.StringVar(value="encrypt")
        tog = tk.Frame(ctrl, bg=COLORS["surface2"])
        tog.pack(side="left")
        self._ss_enc_lbl = tk.Label(tog, text="Encrypt", font=self.font_label,
                                    padx=16, pady=6, cursor="hand2")
        self._ss_dec_lbl = tk.Label(tog, text="Decrypt", font=self.font_label,
                                    padx=16, pady=6, cursor="hand2")
        self._ss_enc_lbl.pack(side="left")
        self._ss_dec_lbl.pack(side="left")
        self._ss_enc_lbl.bind("<Button-1>", lambda e: self._ss_set_mode("encrypt"))
        self._ss_dec_lbl.bind("<Button-1>", lambda e: self._ss_set_mode("decrypt"))
        self._ss_refresh_toggle()

        tk.Frame(ctrl, width=16, bg=COLORS["panel_bg"]).pack(side="left")
        self._btn(ctrl, "Random Key", self._ss_random_key,
                  bg=COLORS["surface2"], fg="#ffffff", font=self.font_label,
                  padx=12, pady=5, hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left")
        self._btn(ctrl, "Default", self._ss_reset,
                  bg=COLORS["surface2"], fg="#ffffff", font=self.font_label,
                  padx=12, pady=5, hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left", padx=(8, 0))

        # ── KEY grid ──────────────────────────────────────────────────────────
        self._sec_label(outer, 3, "KEY  (plaintext → cipher letter)", pady_top=14)

        grid_outer = tk.Frame(outer, bg=COLORS["panel_bg"])
        grid_outer.grid(row=4, column=0, sticky="ew", pady=(6, 0))

        self._ss_cells = []
        for half in range(2):
            row_frame = tk.Frame(grid_outer, bg=COLORS["panel_bg"])
            row_frame.pack(fill="x", pady=(0, 4))
            for col in range(13):
                idx = half * 13 + col
                letter = chr(65 + idx)
                cell_frame = tk.Frame(row_frame, bg=COLORS["panel_bg"])
                cell_frame.pack(side="left", padx=2)
                tk.Label(cell_frame, text=letter, bg=COLORS["panel_bg"],
                         fg=COLORS["subtext"], font=self.font_small,
                         width=2, anchor="center").pack()
                entry = tk.Entry(cell_frame, width=2,
                                 bg=COLORS["surface"], fg=COLORS["accent"],
                                 insertbackground=COLORS["accent"],
                                 font=self.font_mono, relief="flat",
                                 justify="center",
                                 highlightthickness=1,
                                 highlightbackground=COLORS["border"])
                entry.pack()
                entry.insert(0, SS_DEFAULT_KEY[idx])
                entry.bind("<KeyRelease>", lambda e, i=idx: self._ss_cell_changed(i, e))
                entry.bind("<FocusIn>", lambda e, ent=entry: ent.after(
                    1, lambda: ent.select_range(0, tk.END)))
                self._ss_cells.append(entry)

        self._ss_valid_lbl = tk.Label(grid_outer, text="✓ valid permutation",
                                      bg=COLORS["panel_bg"], fg=COLORS["green"],
                                      font=self.font_small)
        self._ss_valid_lbl.pack(anchor="w", pady=(4, 0))

        # ── Button row ────────────────────────────────────────────────────────
        brow = tk.Frame(outer, bg=COLORS["panel_bg"])
        brow.grid(row=5, column=0, sticky="w", pady=(14, 0))

        self._ss_status = tk.StringVar()
        self._btn(brow, "Clear", self._ss_clear,
                  bg=COLORS["surface2"], fg="#ffffff",
                  hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left")
        self._btn(brow, "Copy Output",
                  lambda: self._do_copy(self._ss_out, self._ss_status),
                  bg=COLORS["surface"], fg="#ffffff",
                  padx=18, pady=7, hover_bg=COLORS["surface_hover"]
                  ).pack(side="left", padx=(8, 0))
        self._btn(brow, "Load .txt",
                  lambda: self._load_file(self._ss_in, self._ss_run),
                  bg=COLORS["surface2"], fg=COLORS["yellow"],
                  padx=18, pady=7, hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left", padx=(8, 0))
        _SS_EXAMPLE = (
            'Sy l nlx sr pyyacao l ylwj eiswi upar lulsxrj isr sxrjsxwjr, ia esmm rwctjsxsza sj '
            'wmpramh, lxo txmarr jia aqsoaxwa sr pqaceiamnsxu, ia esmm caytra jp famsaqa sj. Sy, '
            'px jia pjiac ilxo, ia sr pyyacao rpnajisxu eiswi lyypcor l calrpx ypc lwjsxu sx '
            'lwwpcolxwa jp isr sxrjsxwjr, ia esmm lwwabj sj aqax px jia rmsuijarj aqsoaxwa. Jia '
            'pcsusx py nhjir sr agbmlsxao sx jisr elh. -Facjclxo Ctrramm'
        )
        self._btn(brow, "example input",
                  lambda: (self._ss_in.delete("1.0", "end"),
                           self._ss_in.insert("1.0", _SS_EXAMPLE),
                           self._ss_run()),
                  bg=COLORS["accent_dim"], fg=COLORS["subtext"],
                  padx=10, pady=7, hover_bg=COLORS["surface_hover"]
                  ).pack(side="left", padx=(8, 0))
        self._ss_hack_btn = self._btn(brow, "Auto Decrypt",
                                      self._ss_hack,
                                      bg=COLORS["surface2"], fg=COLORS["green"],
                                      padx=18, pady=7,
                                      hover_bg=COLORS["surface2_hover"])
        self._ss_hack_btn.pack(side="left", padx=(8, 0))
        self._ss_hack_hint = tk.Label(brow, text="", bg=COLORS["panel_bg"],
                                      fg=COLORS["subtext"], font=self.font_small)
        self._ss_hack_hint.pack(side="left", padx=(4, 0))
        self._ss_status_lbl = tk.Label(brow, textvariable=self._ss_status,
                                       bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                                       font=self.font_label)
        self._ss_status_lbl.pack(side="left", padx=(10, 0))

        # ── Divider ───────────────────────────────────────────────────────────
        tk.Frame(outer, height=1, bg=COLORS["border"]
                 ).grid(row=6, column=0, sticky="ew", pady=(14, 0))

        # ── Side-by-side INPUT / OUTPUT ───────────────────────────────────────
        io_frame = tk.Frame(outer, bg=COLORS["panel_bg"])
        io_frame.grid(row=7, column=0, sticky="nsew", pady=(14, 0))
        io_frame.grid_columnconfigure(0, weight=1)
        io_frame.grid_columnconfigure(1, weight=1)
        io_frame.grid_rowconfigure(1, weight=1)

        inp_hdr = tk.Frame(io_frame, bg=COLORS["panel_bg"])
        inp_hdr.grid(row=0, column=0, sticky="ew", pady=(0, 4))
        tk.Label(inp_hdr, text="INPUT", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w").pack(side="left")
        self._ss_len_lbl = tk.Label(inp_hdr, text="", bg=COLORS["panel_bg"],
                                    fg=COLORS["subtext"], font=self.font_small)
        self._ss_len_lbl.pack(side="left", padx=(8, 0))

        tk.Label(io_frame, text="OUTPUT", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w"
                 ).grid(row=0, column=1, sticky="w", padx=(12, 0), pady=(0, 4))

        inf, self._ss_in = self._make_textbox(io_frame, 12)
        inf.grid(row=1, column=0, sticky="nsew")
        self._ss_in.bind("<KeyRelease>", lambda e: self._ss_run())

        outf, self._ss_out = self._make_textbox(io_frame, 12, editable=False,
                                                fg=COLORS["green"])
        outf.grid(row=1, column=1, sticky="nsew", padx=(12, 0))

    # ── Simple Sub helpers ────────────────────────────────────────────────────

    def _ss_get_key(self) -> str:
        result = []
        for i in range(26):
            val = self._ss_cells[i].get().upper()
            result.append(val[0] if val and val[0] in SS_LETTERS else '_')
        return ''.join(result)

    def _ss_fill_grid(self, key):
        for i, entry in enumerate(self._ss_cells):
            entry.delete(0, 'end')
            if i < len(key):
                entry.insert(0, key[i].upper())
        self._ss_update_validity()

    def _ss_cell_changed(self, idx, event):
        entry = self._ss_cells[idx]
        typed = event.char.upper() if event.char else ''
        if len(typed) == 1 and typed in SS_LETTERS:
            # A real letter was typed — normalize to a single uppercase char.
            entry.delete(0, 'end')
            entry.insert(0, typed)
            entry.icursor('end')
        else:
            # Modifier / navigation key (Shift, arrows, …) or an invalid char.
            # Only rewrite when the cell actually holds something invalid, so
            # pressing Shift or an arrow key never erases a valid letter.
            raw = entry.get()
            cleaned = ''.join(c for c in raw.upper() if c in SS_LETTERS)[:1]
            if raw != cleaned:
                entry.delete(0, 'end')
                entry.insert(0, cleaned)
                entry.icursor('end')
        self._ss_update_validity()
        self._ss_run()

    def _ss_update_validity(self):
        key = self._ss_get_key()
        actual = [c for c in key if c != '_']
        empty_count = key.count('_')
        counts = {}
        for c in actual:
            counts[c] = counts.get(c, 0) + 1
        dups = {c for c, n in counts.items() if n > 1}
        missing = set(SS_LETTERS) - set(actual)
        for i, entry in enumerate(self._ss_cells):
            v = key[i] if i < len(key) else '_'
            entry.config(highlightbackground=COLORS["red"] if v in dups else COLORS["border"])
        if not dups and not missing and empty_count == 0:
            self._ss_valid_lbl.config(text="✓ valid permutation", fg=COLORS["green"])
        else:
            parts = []
            if empty_count:
                parts.append(f"빈 칸 {empty_count}개")
            if dups:
                parts.append(f"중복: {' '.join(sorted(dups))}")
            if missing:
                parts.append(f"누락: {' '.join(sorted(missing))}")
            self._ss_valid_lbl.config(text="⚠  " + " · ".join(parts), fg=COLORS["yellow"])

    def _ss_set_mode(self, mode):
        self._ss_mode.set(mode)
        self._ss_refresh_toggle()
        self._ss_run()

    def _ss_refresh_toggle(self):
        enc = self._ss_mode.get() == "encrypt"
        self._ss_enc_lbl.config(bg=COLORS["accent"]   if enc     else COLORS["surface2"],
                                 fg=COLORS["bg"]       if enc     else COLORS["subtext"])
        self._ss_dec_lbl.config(bg=COLORS["accent"]   if not enc else COLORS["surface2"],
                                 fg=COLORS["bg"]       if not enc else COLORS["subtext"])

    def _ss_warn(self, msg):
        self._ss_status.set(msg)
        self._ss_status_lbl.config(fg=COLORS["red"])

    def _ss_partial_translate(self, key, msg, mode):
        # Best-effort translation with an incomplete/invalid key: letters that
        # cannot be resolved unambiguously become '_'. `key[i]` is the cipher
        # letter that plaintext SS_LETTERS[i] maps to (or '_' if the cell is
        # empty). For decrypt we build the reverse (cipher→plaintext) map and
        # drop any cipher letter claimed by more than one plaintext cell, so a
        # duplicate never produces a bogus decryption.
        if mode == "encrypt":
            table = {SS_LETTERS[i]: c for i, c in enumerate(key) if c != '_'}
        else:
            counts = {}
            for c in key:
                if c != '_':
                    counts[c] = counts.get(c, 0) + 1
            table = {c: SS_LETTERS[i] for i, c in enumerate(key)
                     if c != '_' and counts[c] == 1}
        out = []
        for ch in msg:
            up = ch.upper()
            if up in SS_LETTERS:
                mapped = table.get(up)
                if mapped is None:
                    out.append('_')
                else:
                    out.append(mapped if ch.isupper() else mapped.lower())
            else:
                out.append(ch)
        return ''.join(out)

    def _ss_run(self):
        msg = self._ss_in.get("1.0", "end-1c")
        n = len(msg)
        self._ss_len_lbl.config(text=f"({n}자)" if n > 0 else "")
        if not msg:
            self._write_output(self._ss_out, "")
            self._ss_status.set("")
            self._ss_status_lbl.config(fg=COLORS["subtext"])
            return
        key = self._ss_get_key()
        actual = [c for c in key if c != '_']
        counts = {}
        for c in actual:
            counts[c] = counts.get(c, 0) + 1
        dups = sorted({c for c, cnt in counts.items() if cnt > 1})
        missing = sorted(set(SS_LETTERS) - set(actual))
        empty = key.count('_')
        if empty == 0 and not dups and not missing:
            # Full valid permutation — exact encrypt/decrypt.
            if self._ss_mode.get() == "encrypt":
                result = ss_encrypt(key, msg)
            else:
                result = ss_decrypt(key, msg)
            self._write_output(self._ss_out, result)
            self._ss_status.set("")
            self._ss_status_lbl.config(fg=COLORS["subtext"])
            return
        # Partial/invalid key — still update OUTPUT live, leaving unresolved
        # letters as '_' so manual solving is reflected immediately.
        result = self._ss_partial_translate(key, msg, self._ss_mode.get())
        self._write_output(self._ss_out, result)
        parts = []
        if empty:
            parts.append(f"빈 칸 {empty}개")
        if dups:
            parts.append(f"중복 {' '.join(dups)}")
        if missing:
            shown = missing[:5]
            suffix = '…' if len(missing) > 5 else ''
            parts.append(f"누락 {' '.join(shown)}{suffix}")
        self._ss_status.set("◐ 부분 변환 — " + (" · ".join(parts) if parts else ""))
        self._ss_status_lbl.config(fg=COLORS["yellow"])

    def _ss_clear(self):
        self._ss_in.delete("1.0", "end")
        self._ss_len_lbl.config(text="")
        self._write_output(self._ss_out, "")
        self._ss_status.set("")
        self._ss_status_lbl.config(fg=COLORS["subtext"])

    def _ss_reset(self):
        self._ss_fill_grid(SS_DEFAULT_KEY)
        self._ss_run()

    def _ss_random_key(self):
        self._ss_fill_grid(ss_random_key())
        self._ss_run()

    def _ss_hack(self):
        msg = self._ss_in.get("1.0", "end-1c")
        if not msg:
            self._ss_warn("⚠  INPUT에 텍스트를 입력하세요.")
            return
        # Auto Decrypt is a decryption — keep the mode consistent so that any
        # manual cell edits afterward update OUTPUT in the same direction.
        self._ss_mode.set("decrypt")
        self._ss_refresh_toggle()
        self._ss_hack_btn.config(text="진행 중...")
        self._ss_hack_hint.config(text="잠시 기다려주세요…")
        self._ss_status.set("Hacking...")
        self._ss_status_lbl.config(fg=COLORS["subtext"])
        self.after(1, self._ss_hack_run)

    def _ss_hack_run(self):
        import simpleSubHacker
        msg = self._ss_in.get("1.0", "end-1c")
        if not msg:
            self._ss_hack_btn.config(text="Auto Decrypt")
            self._ss_hack_hint.config(text="")
            return
        mapping = simpleSubHacker.hackSimpleSub(msg)
        hacked = simpleSubHacker.decryptWithCipherletterMapping(msg, mapping)
        self._write_output(self._ss_out, hacked)
        for entry in self._ss_cells:
            entry.delete(0, 'end')
        solved_count = 0
        for cipherletter in SS_LETTERS:
            if len(mapping[cipherletter]) == 1:
                plain_letter = mapping[cipherletter][0]
                plain_idx = SS_LETTERS.index(plain_letter)
                self._ss_cells[plain_idx].delete(0, 'end')
                self._ss_cells[plain_idx].insert(0, cipherletter)
                solved_count += 1
        self._ss_update_validity()
        self._ss_hack_btn.config(text="Auto Decrypt")
        self._ss_hack_hint.config(text="")
        if solved_count == 26:
            self._ss_status.set("✓ 완전 해독 (26/26)")
            self._ss_status_lbl.config(fg=COLORS["green"])
        else:
            self._ss_status.set(f"◐ 부분 해독 ({solved_count}/26) — 나머지 칸을 채워보세요")
            self._ss_status_lbl.config(fg=COLORS["yellow"])

    # ── Playfair Cipher panel ─────────────────────────────────────────────────

    def _build_playfair_panel(self, parent, cipher):
        parent.grid_rowconfigure(0, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        # Wrap everything in a scrollable canvas — the panel is taller than
        # the window, so a fixed layout without scrolling would squash rows.
        container = tk.Frame(parent, bg=COLORS["panel_bg"])
        container.grid(row=0, column=0, sticky="nsew")
        container.grid_rowconfigure(0, weight=1)
        container.grid_columnconfigure(0, weight=1)

        vscroll = tk.Scrollbar(container, orient="vertical",
                               bg=COLORS["surface2"], troughcolor=COLORS["panel_bg"],
                               activebackground=COLORS["accent"], relief="flat", width=12)
        scan = tk.Canvas(container, bg=COLORS["panel_bg"], highlightthickness=0,
                         yscrollcommand=vscroll.set)
        vscroll.config(command=scan.yview)
        scan.grid(row=0, column=0, sticky="nsew")
        vscroll.grid(row=0, column=1, sticky="ns")
        self._pf_scan = scan

        holder = tk.Frame(scan, bg=COLORS["panel_bg"])
        holder_id = scan.create_window((0, 0), window=holder, anchor="nw")
        holder.grid_columnconfigure(0, weight=1)
        holder.bind("<Configure>",
                    lambda e: scan.configure(scrollregion=scan.bbox("all")))
        scan.bind("<Configure>",
                  lambda e: scan.itemconfigure(holder_id, width=e.width))
        self.bind_all("<MouseWheel>", self._pf_on_wheel)

        outer = tk.Frame(holder, bg=COLORS["panel_bg"])
        outer.grid(row=0, column=0, sticky="nsew", padx=32, pady=28)
        outer.grid_columnconfigure(0, weight=1)

        # ── Title ─────────────────────────────────────────────────────────────
        tk.Label(outer, text=cipher["name"], bg=COLORS["panel_bg"],
                 fg=COLORS["text"], font=self.font_title, anchor="w"
                 ).grid(row=0, column=0, sticky="w")
        tk.Label(outer, text=cipher["description"], bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_label, anchor="w",
                 justify="left", wraplength=720
                 ).grid(row=1, column=0, sticky="w", pady=(4, 0))

        # ── Mode + Key ────────────────────────────────────────────────────────
        ctrl = tk.Frame(outer, bg=COLORS["panel_bg"])
        ctrl.grid(row=2, column=0, sticky="w", pady=(16, 0))

        tk.Label(ctrl, text="Mode:", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_label).pack(side="left", padx=(0, 8))

        self._pf_mode = tk.StringVar(value="encrypt")
        tog = tk.Frame(ctrl, bg=COLORS["surface2"])
        tog.pack(side="left")
        self._pf_enc_lbl = tk.Label(tog, text="Encrypt", font=self.font_label,
                                    padx=16, pady=6, cursor="hand2")
        self._pf_dec_lbl = tk.Label(tog, text="Decrypt", font=self.font_label,
                                    padx=16, pady=6, cursor="hand2")
        self._pf_enc_lbl.pack(side="left")
        self._pf_dec_lbl.pack(side="left")
        self._pf_enc_lbl.bind("<Button-1>", lambda e: self._pf_set_mode("encrypt"))
        self._pf_dec_lbl.bind("<Button-1>", lambda e: self._pf_set_mode("decrypt"))
        self._pf_refresh_toggle()

        tk.Frame(ctrl, width=20, bg=COLORS["panel_bg"]).pack(side="left")

        tk.Label(ctrl, text="Key:", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_label).pack(side="left", padx=(0, 8))

        self._pf_key_var = tk.StringVar(value="PLAYFAIR EXAMPLE")
        self._pf_key_entry = tk.Entry(ctrl, textvariable=self._pf_key_var,
                                      width=20, bg=COLORS["surface"], fg=COLORS["accent"],
                                      insertbackground=COLORS["accent"],
                                      font=self.font_mono, relief="flat",
                                      highlightthickness=1,
                                      highlightbackground=COLORS["border"])
        self._pf_key_entry.pack(side="left")
        self._pf_key_entry.bind("<KeyRelease>", lambda e: self._pf_key_changed())

        tk.Label(ctrl, text="  (J = I)", bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_small).pack(side="left")

        # ── Key Square ────────────────────────────────────────────────────────
        self._sec_label(outer, 3, "KEY SQUARE  (5×5)", pady_top=14)

        sq_frame = tk.Frame(outer, bg=COLORS["panel_bg"])
        sq_frame.grid(row=4, column=0, sticky="w", pady=(6, 0))

        cell = 40
        self._pf_canvas = tk.Canvas(sq_frame, width=cell*5, height=cell*5,
                                    bg=COLORS["panel_bg"], highlightthickness=0)
        self._pf_canvas.pack()
        self._pf_render_square(pf_build_square(self._pf_key_var.get()))

        # ── Button row ────────────────────────────────────────────────────────
        brow = tk.Frame(outer, bg=COLORS["panel_bg"])
        brow.grid(row=5, column=0, sticky="w", pady=(14, 0))

        self._pf_status = tk.StringVar()
        self._btn(brow, "Clear", self._pf_clear,
                  bg=COLORS["surface2"], fg="#ffffff",
                  hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left")
        self._btn(brow, "Copy Output",
                  lambda: self._do_copy(self._pf_out, self._pf_status),
                  bg=COLORS["surface"], fg="#ffffff",
                  padx=18, pady=7, hover_bg=COLORS["surface_hover"]
                  ).pack(side="left", padx=(8, 0))
        self._btn(brow, "Load .txt",
                  lambda: self._load_file(self._pf_in, self._pf_run),
                  bg=COLORS["surface2"], fg=COLORS["yellow"],
                  padx=18, pady=7, hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left", padx=(8, 0))
        _PF_EXAMPLE = "Hide the gold in the tree stump"
        self._btn(brow, "example input",
                  lambda: (self._pf_in.delete("1.0", "end"),
                           self._pf_in.insert("1.0", _PF_EXAMPLE),
                           self._pf_run()),
                  bg=COLORS["accent_dim"], fg=COLORS["subtext"],
                  padx=10, pady=7, hover_bg=COLORS["surface_hover"]
                  ).pack(side="left", padx=(8, 0))
        self._pf_status_lbl = tk.Label(brow, textvariable=self._pf_status,
                                        bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                                        font=self.font_label)
        self._pf_status_lbl.pack(side="left", padx=(10, 0))

        # ── Divider ───────────────────────────────────────────────────────────
        tk.Frame(outer, height=1, bg=COLORS["border"]
                 ).grid(row=6, column=0, sticky="ew", pady=(14, 0))

        # ── Side-by-side INPUT / OUTPUT ───────────────────────────────────────
        io_frame = tk.Frame(outer, bg=COLORS["panel_bg"])
        io_frame.grid(row=7, column=0, sticky="nsew", pady=(14, 0))
        io_frame.grid_columnconfigure(0, weight=1)
        io_frame.grid_columnconfigure(1, weight=1)
        io_frame.grid_rowconfigure(1, weight=1)

        inp_hdr = tk.Frame(io_frame, bg=COLORS["panel_bg"])
        inp_hdr.grid(row=0, column=0, sticky="ew", pady=(0, 4))
        tk.Label(inp_hdr, text="INPUT", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w").pack(side="left")
        self._pf_len_lbl = tk.Label(inp_hdr, text="", bg=COLORS["panel_bg"],
                                    fg=COLORS["subtext"], font=self.font_small)
        self._pf_len_lbl.pack(side="left", padx=(8, 0))

        tk.Label(io_frame, text="OUTPUT", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w"
                 ).grid(row=0, column=1, sticky="w", padx=(12, 0), pady=(0, 4))

        inf, self._pf_in = self._make_textbox(io_frame, 16)
        inf.grid(row=1, column=0, sticky="nsew")
        self._pf_in.bind("<KeyRelease>", lambda e: self._pf_run())

        outf, self._pf_out = self._make_textbox(io_frame, 16, editable=False,
                                                fg=COLORS["green"])
        outf.grid(row=1, column=1, sticky="nsew", padx=(12, 0))

        # ── Divider ───────────────────────────────────────────────────────────
        tk.Frame(outer, height=1, bg=COLORS["border"]
                 ).grid(row=8, column=0, sticky="ew", pady=(14, 0))

        # ── Digraph pairs display ─────────────────────────────────────────────
        # Shows the INPUT text grouped into 2-char Playfair blocks in real time.
        # Odd trailing letter is shown alone (identical to encrypt/decrypt
        # behaviour). Read-only; styled to match the OUTPUT box.
        pairs_hdr = tk.Frame(outer, bg=COLORS["panel_bg"])
        pairs_hdr.grid(row=9, column=0, sticky="ew", pady=(12, 4))
        tk.Label(pairs_hdr, text="INPUT  (2문자 블록)", bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_sec, anchor="w").pack(side="left")
        self._pf_pairs_lbl = tk.Label(pairs_hdr, text="", bg=COLORS["panel_bg"],
                                      fg=COLORS["subtext"], font=self.font_small)
        self._pf_pairs_lbl.pack(side="left", padx=(8, 0))

        pairsf, self._pf_pairs_box = self._make_textbox(
            outer, 16, editable=False, fg=COLORS["accent"])
        pairsf.grid(row=10, column=0, sticky="ew")

        # ── Divider ───────────────────────────────────────────────────────────
        tk.Frame(outer, height=1, bg=COLORS["border"]
                 ).grid(row=11, column=0, sticky="ew", pady=(14, 0))

        # ── Digraph frequency chart ───────────────────────────────────────────
        dg_hdr = tk.Frame(outer, bg=COLORS["panel_bg"])
        dg_hdr.grid(row=12, column=0, sticky="ew", pady=(12, 0))
        tk.Label(dg_hdr, text="다이그래프 빈도  (2문자 묶음)", bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_sec, anchor="w").pack(side="left")
        self._pf_dg_info = tk.Label(dg_hdr, text="", bg=COLORS["panel_bg"],
                                    fg=COLORS["subtext"], font=self.font_small)
        self._pf_dg_info.pack(side="left", padx=(8, 0))

        dg_wrap = tk.Frame(outer, bg=COLORS["panel_bg"])
        dg_wrap.grid(row=13, column=0, sticky="ew", pady=(6, 0))
        dg_wrap.grid_columnconfigure(0, weight=1)

        dg_hsb = tk.Scrollbar(dg_wrap, orient="horizontal",
                               bg=COLORS["surface2"], troughcolor=COLORS["surface"],
                               activebackground=COLORS["accent"], relief="flat", width=10)
        self._pf_dg_canvas = tk.Canvas(dg_wrap, height=180, bg=COLORS["panel_bg"],
                                       highlightthickness=0,
                                       xscrollcommand=dg_hsb.set)
        dg_hsb.config(command=self._pf_dg_canvas.xview)
        self._pf_dg_canvas.grid(row=0, column=0, sticky="ew")
        dg_hsb.grid(row=1, column=0, sticky="ew")
        self._pf_dg_canvas.bind(
            "<Configure>",
            lambda e: self._pf_render_digraphs(
                self._pf_dg_canvas,
                getattr(self._pf_dg_canvas, "_pf_counts", {})))

        # ── Repeated-pattern finder ───────────────────────────────────────────
        # Finds all substrings of length 3 … len(cleaned)//2 that appear ≥ 2
        # times in the Playfair-cleaned INPUT text. Results shown below the
        # bar chart, sorted by count desc then length desc.
        pat_hdr = tk.Frame(outer, bg=COLORS["panel_bg"])
        pat_hdr.grid(row=14, column=0, sticky="ew", pady=(14, 4))
        tk.Label(pat_hdr, text="반복 패턴", bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_sec, anchor="w").pack(side="left")
        self._pf_pat_lbl = tk.Label(pat_hdr, text="", bg=COLORS["panel_bg"],
                                    fg=COLORS["subtext"], font=self.font_small)
        self._pf_pat_lbl.pack(side="left", padx=(8, 0))

        self._pf_pat_container = tk.Frame(outer, bg=COLORS["panel_bg"])
        self._pf_pat_container.grid(row=15, column=0, sticky="ew", pady=(4, 20))
        self._pf_pat_container.grid_columnconfigure(0, weight=1)

        self._pf_pat_rows = []
        self._pf_selected_pat = None
        self._pf_selected_dg = None
        self._pf_clean_cache = ""

        # Highlight tag for the pairs display box — configured once here.
        self._pf_pairs_box.config(state="normal")
        self._pf_pairs_box.tag_configure("hl",
            background=COLORS["yellow"], foreground=COLORS["bg"])
        self._pf_pairs_box.config(state="disabled")

        self._pf_update_digraphs(self._pf_in.get("1.0", "end-1c"))

    # ── Playfair helpers ──────────────────────────────────────────────────────

    def _pf_render_square(self, square):
        canvas = self._pf_canvas
        canvas.delete("all")
        cell = 40
        for r, row in enumerate(square):
            for c, letter in enumerate(row):
                x0, y0 = c * cell, r * cell
                x1, y1 = x0 + cell, y0 + cell
                canvas.create_rectangle(x0, y0, x1, y1,
                                        fill=COLORS["surface"],
                                        outline=COLORS["border"], width=1)
                canvas.create_text(x0 + cell // 2, y0 + cell // 2,
                                   text=letter,
                                   fill=COLORS["accent"],
                                   font=self.font_mono_lg)

    def _pf_set_mode(self, mode):
        self._pf_mode.set(mode)
        self._pf_refresh_toggle()
        self._pf_run()

    def _pf_refresh_toggle(self):
        enc = self._pf_mode.get() == "encrypt"
        self._pf_enc_lbl.config(bg=COLORS["accent"]   if enc     else COLORS["surface2"],
                                 fg=COLORS["bg"]       if enc     else COLORS["subtext"])
        self._pf_dec_lbl.config(bg=COLORS["accent"]   if not enc else COLORS["surface2"],
                                 fg=COLORS["bg"]       if not enc else COLORS["subtext"])

    def _pf_run(self):
        key = self._pf_key_var.get()
        key_has_digits = any(c.isdigit() for c in key)
        square = pf_build_square(key)
        self._pf_render_square(square)

        msg = self._pf_in.get("1.0", "end-1c")
        n = sum(1 for c in msg if c.isalpha())
        self._pf_len_lbl.config(text=f"({n}자)" if n > 0 else "")
        self._pf_update_digraphs(msg)

        if not msg:
            self._write_output(self._pf_out, "")
            if not key_has_digits:
                self._pf_status.set("")
                self._pf_status_lbl.config(fg=COLORS["subtext"])
            return

        try:
            if self._pf_mode.get() == "encrypt":
                result = pf_encrypt(key, msg)
                self._write_output(self._pf_out, result)
                if not key_has_digits:
                    self._pf_status.set("")
                    self._pf_status_lbl.config(fg=COLORS["subtext"])
            else:
                clean_len = sum(1 for c in msg.upper() if c.isalpha())
                result = pf_decrypt(key, msg)
                self._write_output(self._pf_out, result)
                if clean_len % 2 != 0:
                    self._pf_status.set("⚠  홀수 길이 암호문 — 마지막 글자 무시됨")
                    self._pf_status_lbl.config(fg=COLORS["yellow"])
                elif not key_has_digits:
                    self._pf_status.set("")
                    self._pf_status_lbl.config(fg=COLORS["subtext"])
        except Exception as ex:
            self._write_output(self._pf_out, "")
            self._pf_status.set(f"⚠  {ex}")
            self._pf_status_lbl.config(fg=COLORS["red"])

    def _pf_key_changed(self):
        raw = self._pf_key_var.get()
        upper = raw.upper()
        if upper != raw:
            pos = self._pf_key_entry.index(tk.INSERT)
            self._pf_key_var.set(upper)
            self._pf_key_entry.icursor(pos)
        if any(c.isdigit() for c in upper):
            self._pf_status.set("⚠  Key에 숫자는 사용할 수 없습니다 — 알파벳만 유효")
            self._pf_status_lbl.config(fg=COLORS["yellow"])
        else:
            self._pf_status.set("")
            self._pf_status_lbl.config(fg=COLORS["subtext"])
        self._pf_run()

    def _pf_on_wheel(self, e):
        # Scroll the panel canvas — unless the pointer is over a Text box,
        # which scrolls itself.
        w = self.winfo_containing(e.x_root, e.y_root)
        while w is not None:
            if isinstance(w, tk.Text):
                return
            w = getattr(w, "master", None)
        self._pf_scan.yview_scroll(self._wheel_units(e.delta), "units")

    def _pf_clear(self):
        self._pf_in.delete("1.0", "end")
        self._pf_len_lbl.config(text="")
        self._write_output(self._pf_out, "")
        self._pf_status.set("")
        self._pf_status_lbl.config(fg=COLORS["subtext"])
        self._pf_selected_pat = None
        self._pf_selected_dg = None
        self._pf_clean_cache = ""
        self._pf_update_digraphs("")

    # ── Digraph / pattern helpers ───────────────────────────────────────────

    @staticmethod
    def _pf_clean(text):
        return ''.join(('I' if c == 'J' else c)
                       for c in text.upper() if c.isalpha())

    @staticmethod
    def _pf_digraph_counts(text):
        import collections
        clean = ''.join(('I' if c == 'J' else c)
                        for c in text.upper() if c.isalpha())
        pairs = [clean[i:i + 2] for i in range(0, len(clean) - 1, 2)]
        return collections.Counter(pairs)

    def _pf_update_digraphs(self, text):
        clean = self._pf_clean(text)
        self._pf_clean_cache = clean

        # ── Pairs display ────────────────────────────────────────────────
        # Tokens: full pairs plus a lone final char when length is odd.
        tokens = [clean[i:i + 2] for i in range(0, len(clean) - 1, 2)]
        if len(clean) % 2 == 1:
            tokens.append(clean[-1])
        pairs_text = ' '.join(tokens)
        self._write_output(self._pf_pairs_box, pairs_text)
        self._pf_pairs_lbl.config(
            text=f"{len(tokens)} 블록" if tokens else "")

        # ── Frequency chart ──────────────────────────────────────────────
        import collections
        pairs = [clean[i:i + 2] for i in range(0, len(clean) - 1, 2)]
        counts = collections.Counter(pairs)
        total = sum(counts.values())
        distinct = len(counts)
        self._pf_dg_info.config(
            text=f"{total} 쌍 · {distinct}종" if total else "")
        self._pf_selected_dg = None
        self._pf_render_digraphs(self._pf_dg_canvas, counts)

        # ── Pattern finder ───────────────────────────────────────────────
        self._pf_update_patterns(clean)

    def _pf_update_patterns(self, clean):
        top_px = self._pf_scan.canvasy(0)

        # Reset selection and any existing highlight whenever the list rebuilds.
        self._pf_selected_pat = None
        self._pf_pairs_box.config(state="normal")
        self._pf_pairs_box.tag_remove("hl", "1.0", "end")
        self._pf_pairs_box.config(state="disabled")

        n = len(clean)
        max_len = n // 2
        if max_len < 4:
            self._pf_pat_lbl.config(text="")
            self._pf_show_pat_message("패턴 분석을 위해 알파벳 8자 이상 입력하세요.")
            self._pf_restore_scroll(top_px)
            return

        # Count even-length substrings only (4, 6, 8 …).
        # Odd-length patterns straddle Playfair digraph boundaries and are
        # not directly useful for Kasiski-style analysis.
        CAP = 1000
        s = clean[:CAP]
        m = len(s)
        max_search = min(max_len, m // 2)
        # Round down to nearest even number.
        if max_search % 2 == 1:
            max_search -= 1
        counts = {}
        for length in range(4, max_search + 1, 2):
            for i in range(m - length + 1):
                sub = s[i:i + length]
                counts[sub] = counts.get(sub, 0) + 1

        repeated = [(pat, cnt) for pat, cnt in counts.items() if cnt >= 2]

        if not repeated:
            self._pf_pat_lbl.config(text="")
            self._pf_show_pat_message("반복되는 패턴이 없습니다.")
            self._pf_restore_scroll(top_px)
            return

        # Sort: length asc, count desc, alphabetical.
        repeated.sort(key=lambda x: (len(x[0]), -x[1], x[0]))
        self._pf_pat_lbl.config(
            text=f"{len(repeated)}종  (짝수 길이 4~{max_search})")
        self._pf_build_pat_rows(repeated)
        self._pf_restore_scroll(top_px)

    def _pf_clear_pat_rows(self):
        for r in self._pf_pat_rows:
            r["frame"].destroy()
        self._pf_pat_rows = []
        for w in self._pf_pat_container.winfo_children():
            w.destroy()

    def _pf_show_pat_message(self, text):
        self._pf_clear_pat_rows()
        tk.Label(self._pf_pat_container, text=text,
                 bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_label, anchor="w"
                 ).pack(fill="x", padx=4, pady=2)

    def _pf_build_pat_rows(self, repeated):
        self._pf_clear_pat_rows()
        for pat, cnt in repeated:
            row = tk.Frame(self._pf_pat_container, bg=COLORS["panel_bg"])
            row.pack(fill="x", anchor="w", pady=1)
            dot = tk.Label(row, text="○", fg=COLORS["subtext"],
                           bg=COLORS["panel_bg"], font=self.font_mono,
                           width=2, cursor="hand2")
            dot.pack(side="left")
            grouped = ' '.join(pat[i:i+2] for i in range(0, len(pat), 2))
            txt = tk.Label(row,
                           text=f"{grouped}   ×{cnt}   (길이 {len(pat)})",
                           fg=COLORS["text"], bg=COLORS["panel_bg"],
                           font=self.font_mono, anchor="w", cursor="hand2")
            txt.pack(side="left")
            cb = lambda e, p=pat: self._pf_select_pattern(p)
            dot.bind("<Button-1>", cb)
            txt.bind("<Button-1>", cb)
            self._pf_pat_rows.append({"pat": pat, "frame": row,
                                      "dot": dot, "txt": txt})

    def _pf_select_pattern(self, pat):
        self._pf_selected_pat = pat
        if self._pf_selected_dg is not None:
            self._pf_selected_dg = None
            self._pf_render_digraphs(self._pf_dg_canvas,
                                     getattr(self._pf_dg_canvas, "_pf_counts", {}))
        self._pf_refresh_pat_selection()
        self._pf_highlight_pattern(pat)

    def _pf_refresh_pat_selection(self):
        for r in self._pf_pat_rows:
            sel = r["pat"] == self._pf_selected_pat
            r["dot"].config(text="●" if sel else "○",
                            fg=COLORS["accent"] if sel else COLORS["subtext"])
            r["txt"].config(fg=COLORS["accent"] if sel else COLORS["text"])

    def _pf_highlight_pattern(self, pat):
        box = self._pf_pairs_box
        box.config(state="normal")
        box.tag_remove("hl", "1.0", "end")
        if pat:
            clean = self._pf_clean_cache
            L = len(pat)
            start = 0
            while True:
                idx = clean.find(pat, start)
                if idx == -1:
                    break
                c0 = 3 * (idx // 2) + (idx % 2)
                last = idx + L - 1
                c1 = 3 * (last // 2) + (last % 2)
                box.tag_add("hl", f"1.{c0}", f"1.{c1 + 1}")
                start = idx + 1
        box.config(state="disabled")

    def _pf_select_digraph(self, dg):
        self._pf_selected_dg = None if self._pf_selected_dg == dg else dg
        if self._pf_selected_pat is not None:
            self._pf_selected_pat = None
            self._pf_refresh_pat_selection()
        self._pf_highlight_digraph(self._pf_selected_dg)
        self._pf_render_digraphs(self._pf_dg_canvas,
                                 getattr(self._pf_dg_canvas, "_pf_counts", {}))

    def _pf_highlight_digraph(self, dg):
        box = self._pf_pairs_box
        box.config(state="normal")
        box.tag_remove("hl", "1.0", "end")
        if dg:
            clean = self._pf_clean_cache
            n = len(clean)
            for k in range(0, n - 1, 2):
                if clean[k:k + 2] == dg:
                    c0 = 3 * (k // 2)
                    box.tag_add("hl", f"1.{c0}", f"1.{c0 + 2}")
        box.config(state="disabled")

    def _pf_restore_scroll(self, top_px):
        scan = self._pf_scan
        scan.update_idletasks()
        bbox = scan.bbox("all")
        if not bbox:
            return
        scan.configure(scrollregion=bbox)
        total = bbox[3] - bbox[1]
        if total <= 0:
            return
        max_top = max(0, total - scan.winfo_height())
        target = min(max(0.0, top_px - bbox[1]), max_top)
        scan.yview_moveto(target / total)

    def _pf_render_digraphs(self, cv, counts):
        # Bar chart of digraph frequencies, sorted most-frequent first. Unlike
        # the A–Z letter chart there are up to 25×25 possible digraphs, so only
        # the ones that occur are drawn, and the list is capped to what fits.
        cv._pf_counts = counts
        cv.delete("all")
        w = cv.winfo_width()
        h = cv.winfo_height()
        if w < 20 or h < 20:
            return

        left, right, top, bottom = 44, 16, 16, 34
        plot_w = w - left - right
        plot_h = h - top - bottom
        if plot_w < 24 or plot_h < 20:
            return
        base_y = top + plot_h

        total = sum(counts.values())
        if total == 0:
            cv.create_text(left + plot_w / 2, top + plot_h / 2,
                           text="다이그래프 없음 — INPUT에 알파벳 2자 이상 입력",
                           fill=COLORS["subtext"], font=self.font_label)
            cv.configure(scrollregion=(0, 0, w, h))
            return

        # Most frequent first, alphabetical tie-break. All bars shown — no cap.
        items = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        mx = items[0][1]
        max_pct = mx / total * 100

        # Fixed slot width so every bar is readable regardless of count.
        SLOT = 36
        bar_w = SLOT * 0.62
        content_w = left + len(items) * SLOT + right
        # Expand scrollregion to content; viewport width is the minimum.
        cv.configure(scrollregion=(0, 0, max(content_w, w), h))

        # Pick a "nice" y-axis top and tick spacing (~5 gridlines).
        if max_pct <= 0:
            nice_top, tick = 1.0, 0.5
        else:
            raw = max_pct / 5.0
            mag = 10 ** math.floor(math.log10(raw))
            tick = 10 * mag
            for m in (1, 2, 2.5, 5, 10):
                if m * mag >= raw:
                    tick = m * mag
                    break
            nice_top = math.ceil(max_pct / tick) * tick
            if nice_top <= 0:
                nice_top = tick

        # Horizontal gridlines across full content width + y-axis labels.
        steps = int(round(nice_top / tick))
        for s in range(steps + 1):
            val = tick * s
            y = base_y - (val / nice_top) * plot_h
            cv.create_line(left, y, max(content_w, w), y,
                           fill=COLORS["accent_dim"] if s else COLORS["border"])
            cv.create_text(left - 6, y, text=f"{val:g}%", anchor="e",
                           fill=COLORS["subtext"], font=self.font_small)

        # Bars — all digraphs. Tallest bar(s) green. Selected bar gets accent outline.
        for i, (dg, cnt) in enumerate(items):
            cx = left + SLOT * (i + 0.5)
            bh = (cnt / total * 100 / nice_top) * plot_h
            y0 = base_y - bh
            sel = (dg == self._pf_selected_dg)
            color = COLORS["green"] if cnt == mx else COLORS["accent"]
            tag = f"dgcol{i}"
            if sel:
                cv.create_rectangle(cx - SLOT / 2 + 2, top,
                                    cx + SLOT / 2 - 2, base_y,
                                    outline=COLORS["accent"], width=2,
                                    fill="", tags=(tag,))
            if bh >= 1:
                cv.create_rectangle(cx - bar_w / 2, y0, cx + bar_w / 2, base_y,
                                    fill=color, outline="", tags=(tag,))
            cv.create_text(cx, base_y + 12, text=dg,
                           fill=COLORS["accent"] if sel else COLORS["text"],
                           font=self.font_small, tags=(tag,))
            cv.create_text(cx, y0 - 7, text=str(cnt),
                           fill=COLORS["subtext"], font=self.font_small,
                           tags=(tag,))
            cv.tag_bind(tag, "<Button-1>",
                        lambda e, d=dg: self._pf_select_digraph(d))
            cv.tag_bind(tag, "<Enter>", lambda e: cv.config(cursor="hand2"))
            cv.tag_bind(tag, "<Leave>", lambda e: cv.config(cursor=""))

        # Baseline axis across full content width.
        cv.create_line(left, base_y, max(content_w, w), base_y,
                       fill=COLORS["subtext"])

    # ── Vigenère Cipher panel ─────────────────────────────────────────────────

    def _build_vigenere_panel(self, parent, cipher):
        import itertools

        parent.grid_rowconfigure(0, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        outer = tk.Frame(parent, bg=COLORS["panel_bg"])
        outer.grid(row=0, column=0, sticky="nsew", padx=32, pady=28)
        outer.grid_columnconfigure(0, weight=1)
        outer.grid_rowconfigure(6, weight=1)  # io_frame row stretches

        # ── Title + Description ───────────────────────────────────────────────
        tk.Label(outer, text=cipher["name"], bg=COLORS["panel_bg"],
                 fg=COLORS["text"], font=self.font_title, anchor="w"
                 ).grid(row=0, column=0, sticky="w")
        tk.Label(outer, text=cipher["description"], bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_label, anchor="w",
                 justify="left", wraplength=720
                 ).grid(row=1, column=0, sticky="w", pady=(4, 0))

        # ── Settings row 1: Mode + Key ────────────────────────────────────────
        ctrl1 = tk.Frame(outer, bg=COLORS["panel_bg"])
        ctrl1.grid(row=2, column=0, sticky="w", pady=(16, 0))

        tk.Label(ctrl1, text="Mode:", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_label).pack(side="left", padx=(0, 8))

        self._vg_mode = tk.StringVar(value="encrypt")
        tog = tk.Frame(ctrl1, bg=COLORS["surface2"])
        tog.pack(side="left")
        self._vg_enc_lbl = tk.Label(tog, text="Encrypt", font=self.font_label,
                                    padx=16, pady=6, cursor="hand2")
        self._vg_dec_lbl = tk.Label(tog, text="Decrypt", font=self.font_label,
                                    padx=16, pady=6, cursor="hand2")
        self._vg_enc_lbl.pack(side="left")
        self._vg_dec_lbl.pack(side="left")
        self._vg_enc_lbl.bind("<Button-1>", lambda e: self._vg_set_mode("encrypt"))
        self._vg_dec_lbl.bind("<Button-1>", lambda e: self._vg_set_mode("decrypt"))
        self._vg_refresh_toggle()

        tk.Label(ctrl1, text="Key:", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_label).pack(side="left", padx=(24, 8))

        self._vg_key_var = tk.StringVar()
        self._vg_key_entry = tk.Entry(ctrl1, textvariable=self._vg_key_var,
                                      width=14, bg=COLORS["surface"], fg=COLORS["text"],
                                      insertbackground=COLORS["accent"],
                                      font=self.font_mono, relief="flat",
                                      highlightthickness=1,
                                      highlightbackground=COLORS["border"])
        self._vg_key_entry.pack(side="left")
        self._vg_key_entry.bind("<KeyRelease>", lambda e: self._vg_run())
        self._vg_key_normalizing = False
        def _vg_normalize_key(*_):
            if self._vg_key_normalizing:
                return
            self._vg_key_normalizing = True
            raw = self._vg_key_var.get()
            normalized = ''.join(c for c in raw.upper() if c.isalpha())
            if normalized != raw:
                pos = self._vg_key_entry.index("insert")
                self._vg_key_var.set(normalized)
                self._vg_key_entry.icursor(min(pos, len(normalized)))
            self._vg_key_normalizing = False
        self._vg_key_var.trace_add("write", _vg_normalize_key)

        self._vg_key_hint = tk.Label(ctrl1, text="(A–Z letters only)",
                                     bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                                     font=self.font_small)
        self._vg_key_hint.pack(side="left", padx=(10, 0))

        # ── Settings row 2: Frequency analysis params ─────────────────────────
        ctrl2 = tk.Frame(outer, bg=COLORS["panel_bg"])
        ctrl2.grid(row=3, column=0, sticky="w", pady=(10, 0))

        tk.Label(ctrl2, text="Auto Decrypt (Freq) settings:",
                 bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_label).pack(side="left", padx=(0, 16))

        tk.Label(ctrl2, text="Max Key Length:", bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_label).pack(side="left", padx=(0, 6))
        self._vg_maxlen_var = tk.StringVar(value="16")
        tk.Spinbox(ctrl2, from_=2, to=20, textvariable=self._vg_maxlen_var,
                   width=4, bg=COLORS["surface"], fg=COLORS["text"],
                   insertbackground=COLORS["accent"],
                   buttonbackground=COLORS["surface2"],
                   font=self.font_mono, relief="flat",
                   highlightthickness=1, highlightbackground=COLORS["border"]
                   ).pack(side="left")

        tk.Label(ctrl2, text="Top letters / subkey:", bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_label).pack(side="left", padx=(16, 6))
        self._vg_numfreq_var = tk.StringVar(value="4")
        tk.Spinbox(ctrl2, from_=1, to=13, textvariable=self._vg_numfreq_var,
                   width=4, bg=COLORS["surface"], fg=COLORS["text"],
                   insertbackground=COLORS["accent"],
                   buttonbackground=COLORS["surface2"],
                   font=self.font_mono, relief="flat",
                   highlightthickness=1, highlightbackground=COLORS["border"]
                   ).pack(side="left")

        tk.Label(ctrl2, text=f"  (tries up to topN^keyLen key combos)",
                 bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_small).pack(side="left", padx=(6, 0))

        # ── Button row ────────────────────────────────────────────────────────
        brow = tk.Frame(outer, bg=COLORS["panel_bg"])
        brow.grid(row=4, column=0, sticky="w", pady=(14, 0))

        self._vg_status = tk.StringVar()
        self._vg_hack_running = False
        self._vg_hack_gen = None
        self._vg_hack_mode = None
        self._vg_example_idx = 0

        _VG_EXAMPLES = [
            # Dictionary attack example (key=ZYXWVUTSRQPONMLKJIH from vigenereDictionaryHacker)
            "Tzx isnz eccjxkg nfq lol mys bbqq I lxcz.",
            # Kasiski examination example (classic textbook ciphertext)
            "PPQCA XQVEKG YBNKMAZU YBNGBAL JON I TSZM JYIM. VRAG VOHT VRAU C TKSG. DDWUO XITLAZU VAVV RAZ C VKB QP IWPOU",
            # Full frequency analysis example (Turing ciphertext from vigenereHacker)
            "Adiz Avtzqeci Tmzubb wsa m Pmilqev halpqavtakuoi, lgouqdaf, kdmktsvmztsl, izr xoexghzr kkusitaaf. Vz wsa twbhdg ubalmmzhdad qz hce vmhsgohuqbo ox kaakulmd gxiwvos, krgdurdny i rcmmstugvtawz ca tzm ocicwxfg jf \"stscmilpy\" oid \"uwydptsbuci\" wabt hce Lcdwig eiovdnw. Bgfdny qe kddwtk qjnkqpsmev ba pz tzm roohwz at xoexghzr kkusicw izr vrlqrwxist uboedtuuznum. Pimifo Icmlv Emf DI, Lcdwig owdyzd xwd hce Ywhsmnemzh Xovm mby Cqxtsm Supacg (GUKE) oo Bdmfqclwg Bomk, Tzuhvif'a ocyetzqofifo ositjm. Rcm a lqys ce oie vzav wr Vpt 8, lpq gzclqab mekxabnittq tjr Ymdavn fihog cjgbhvnstkgds. Zm psqikmp o iuejqf jf lmoviiicqg aoj jdsvkavs Uzreiz qdpzmdg, dnutgrdny bts helpar jf lpq pjmtm, mb zlwkffjmwktoiiuix avczqzs ohsb ocplv nuby swbfwigk naf ohw Mzwbms umqcifm. Mtoej bts raj pq kjrcmp oo tzm Zooigvmz Khqauqvl Dincmalwdm, rhwzq vz cjmmhzd gvq ca tzm rwmsl lqgdgfa rcm a kbafzd-hzaumae kaakulmd, hce SKQ. Wi 1948 Tmzubb jgqzsy Msf Zsrmsv'e Qjmhcfwig Dincmalwdm vt Eizqcekbqf Pnadqfnilg, ivzrw pq onsaafsy if bts yenmxckmwvf ca tzm Yoiczmehzr uwydptwze oid tmoohe avfsmekbqr dn eifvzmsbuqvl tqazjgq. Pq kmolm m dvpwz ab ohw ktshiuix pvsaa at hojxtcbefmewn, afl bfzdakfsy okkuzgalqzu xhwuuqvl jmmqoigve gpcz ie hce Tmxcpsgd-Lvvbgbubnkq zqoxtawz, kciup isme xqdgo otaqfqev qz hce 1960k. Bgfdny'a tchokmjivlabk fzsmtfsy if i ofdmavmz krgaqqptawz wi 1952, wzmz vjmgaqlpad iohn wwzq goidt uzgeyix wi tzm Gbdtwl Wwigvwy. Vz aukqdoev bdsvtemzh rilp rshadm tcmmgvqg (xhwuuqvl uiehmalqab) vs sv mzoejvmhdvw ba dmikwz. Hpravs rdev qz 1954, xpsl whsm tow iszkk jqtjrw pug 42id tqdhcdsg, rfjm ugmbddw xawnofqzu. Vn avcizsl lqhzreqzsy tzif vds vmmhc wsa eidcalq; vds ewfvzr svp gjmw wfvzrk jqzdenmp vds vmmhc wsa mqxivmzhvl. Gv 10 Esktwunsm 2009, fgtxcrifo mb Dnlmdbzt uiydviyv, Nfdtaat Dmiem Ywiikbqf Bojlab Wrgez avdw iz cafakuog pmjxwx ahwxcby gv nscadn at ohw Jdwoikp scqejvysit xwd \"hce sxboglavs kvy zm ion tjmmhzd.\" Sa at Haq 2012 i bfdvsbq azmtmd'g widt ion bwnafz tzm Tcpsw wr Zjrva ivdcz eaigd yzmbo Tmzubb a kbmhptgzk dvrvwz wa efiohzd.",
        ]

        def _vg_load_example():
            n = len(_VG_EXAMPLES)
            idx = self._vg_example_idx % n
            text = _VG_EXAMPLES[idx]
            self._vg_in.delete("1.0", "end")
            self._vg_in.insert("1.0", text)
            self._vg_input_changed()
            self._vg_example_idx = idx + 1
            self._vg_example_btn.config(text=f"example {idx + 1}/{n}")

        self._btn(brow, "Clear", self._vg_clear,
                  bg=COLORS["surface2"], fg="#ffffff",
                  hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left")
        self._btn(brow, "Copy Output", self._vg_copy,
                  bg=COLORS["surface"], fg="#ffffff",
                  padx=18, pady=7, hover_bg=COLORS["surface_hover"]
                  ).pack(side="left", padx=(8, 0))
        self._btn(brow, "Load .txt",
                  lambda: self._load_file(self._vg_in, self._vg_input_changed),
                  bg=COLORS["surface2"], fg=COLORS["yellow"],
                  padx=18, pady=7, hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left", padx=(8, 0))
        self._vg_example_btn = self._btn(brow, "example input",
                                         _vg_load_example,
                                         bg=COLORS["accent_dim"], fg=COLORS["subtext"],
                                         padx=10, pady=7, hover_bg=COLORS["surface_hover"])
        self._vg_example_btn.pack(side="left", padx=(8, 0))
        self._vg_dict_btn = self._btn(brow, "Auto Decrypt (Dict)",
                                      lambda: self._vg_hack_start("dict"),
                                      bg=COLORS["surface2"], fg=COLORS["green"],
                                      padx=14, pady=7,
                                      hover_bg=COLORS["surface2_hover"])
        self._vg_dict_btn.pack(side="left", padx=(8, 0))
        self._vg_freq_btn = self._btn(brow, "Auto Decrypt (Freq)",
                                      lambda: self._vg_hack_start("freq"),
                                      bg=COLORS["surface2"], fg=COLORS["green"],
                                      padx=14, pady=7,
                                      hover_bg=COLORS["surface2_hover"])
        self._vg_freq_btn.pack(side="left", padx=(8, 0))
        self._vg_hack_hint = tk.Label(brow, text="", bg=COLORS["panel_bg"],
                                      fg=COLORS["subtext"], font=self.font_small)
        self._vg_hack_hint.pack(side="left", padx=(6, 0))
        self._vg_status_lbl = tk.Label(brow, textvariable=self._vg_status,
                                       bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                                       font=self.font_label)
        self._vg_status_lbl.pack(side="left", padx=(10, 0))

        # ── Divider ───────────────────────────────────────────────────────────
        tk.Frame(outer, height=1, bg=COLORS["border"]
                 ).grid(row=5, column=0, sticky="ew", pady=(14, 0))

        # ── Side-by-side INPUT / OUTPUT ───────────────────────────────────────
        io_frame = tk.Frame(outer, bg=COLORS["panel_bg"])
        io_frame.grid(row=6, column=0, sticky="nsew", pady=(14, 0))
        io_frame.grid_columnconfigure(0, weight=1)
        io_frame.grid_columnconfigure(1, weight=1)
        io_frame.grid_rowconfigure(1, weight=1)

        inp_hdr = tk.Frame(io_frame, bg=COLORS["panel_bg"])
        inp_hdr.grid(row=0, column=0, sticky="ew", pady=(0, 4))
        tk.Label(inp_hdr, text="INPUT", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w").pack(side="left")
        self._vg_len_lbl = tk.Label(inp_hdr, text="", bg=COLORS["panel_bg"],
                                    fg=COLORS["subtext"], font=self.font_small)
        self._vg_len_lbl.pack(side="left", padx=(8, 0))

        tk.Label(io_frame, text="OUTPUT", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w"
                 ).grid(row=0, column=1, sticky="w", padx=(12, 0), pady=(0, 4))

        inf, self._vg_in = self._make_textbox(io_frame, 10)
        inf.grid(row=1, column=0, sticky="nsew")
        self._vg_in.bind("<KeyRelease>", lambda e: self._vg_input_changed())

        outf, self._vg_out = self._make_textbox(io_frame, 10, editable=False,
                                                fg=COLORS["green"])
        outf.grid(row=1, column=1, sticky="nsew", padx=(12, 0))

        # ── Progress box ──────────────────────────────────────────────────────
        prog_hdr = tk.Frame(outer, bg=COLORS["panel_bg"])
        prog_hdr.grid(row=7, column=0, sticky="ew", pady=(16, 4))
        tk.Label(prog_hdr, text="PROGRESS", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w").pack(side="left")
        self._vg_prog_clear_btn = tk.Label(prog_hdr, text="clear log",
                                           bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                                           font=self.font_small, cursor="hand2")
        self._vg_prog_clear_btn.pack(side="left", padx=(12, 0))
        self._vg_prog_clear_btn.bind("<Button-1>", lambda e: self._vg_clear_log())

        progf, self._vg_progress = self._make_textbox(outer, 6, editable=False,
                                                       fg=COLORS["subtext"])
        progf.grid(row=8, column=0, sticky="ew", pady=(0, 0))

        self._vg_raw = ""

    # ── Vigenère helpers ──────────────────────────────────────────────────────

    def _vg_refresh_toggle(self):
        mode = self._vg_mode.get()
        active_bg = COLORS["accent"]
        inactive_bg = COLORS["surface2"]
        active_fg = "#ffffff"
        inactive_fg = COLORS["subtext"]
        if mode == "encrypt":
            self._vg_enc_lbl.config(bg=active_bg, fg=active_fg)
            self._vg_dec_lbl.config(bg=inactive_bg, fg=inactive_fg)
        else:
            self._vg_enc_lbl.config(bg=inactive_bg, fg=inactive_fg)
            self._vg_dec_lbl.config(bg=active_bg, fg=active_fg)

    def _vg_set_mode(self, mode):
        self._vg_mode.set(mode)
        self._vg_refresh_toggle()
        self._vg_run()

    def _vg_warn(self, msg):
        self._vg_status.set(msg)
        self._vg_status_lbl.config(fg=COLORS["red"])

    def _vg_run(self):
        msg = self._vg_in.get("1.0", "end-1c")
        if not msg:
            self._vg_raw = ""
            self._write_output(self._vg_out, "")
            self._vg_status.set("")
            return
        key = self._vg_key_var.get().strip()
        if not key or not key.replace(" ", "").isalpha():
            self._vg_key_hint.config(text="(A–Z letters only)", fg=COLORS["subtext"])
            self._write_output(self._vg_out, "")
            return
        self._vg_key_hint.config(text="", fg=COLORS["subtext"])
        if self._vg_mode.get() == "encrypt":
            result = vg_encrypt(key, msg)
        else:
            result = vg_decrypt(key, msg)
        self._vg_raw = result
        self._write_output(self._vg_out, result)
        self._vg_status.set("")
        self._vg_status_lbl.config(fg=COLORS["subtext"])

    def _vg_input_changed(self):
        self._vg_example_btn.config(text="example input")
        self._vg_example_idx = 0
        if self._vg_hack_running:
            self._vg_cancel_hack()
        n = len(self._vg_in.get("1.0", "end-1c"))
        self._vg_len_lbl.config(text=f"({n}자)" if n > 0 else "")
        self._vg_run()

    def _vg_clear(self):
        if self._vg_hack_running:
            self._vg_cancel_hack()
        self._vg_hack_gen = None
        self._vg_dict_btn.config(text="Auto Decrypt (Dict)")
        self._vg_freq_btn.config(text="Auto Decrypt (Freq)")
        self._vg_hack_hint.config(text="")
        self._vg_example_btn.config(text="example input")
        self._vg_example_idx = 0
        self._vg_in.delete("1.0", "end")
        self._vg_raw = ""
        self._write_output(self._vg_out, "")
        self._vg_len_lbl.config(text="")
        self._vg_status.set("")
        self._vg_status_lbl.config(fg=COLORS["subtext"])

    def _vg_copy(self):
        if not self._vg_raw:
            self._vg_status.set("Nothing to copy.")
            return
        pyperclip.copy(self._vg_raw)
        self._vg_status.set("Copied!")

    def _vg_log(self, line):
        self._vg_progress.config(state="normal")
        self._vg_progress.insert("end", line + "\n")
        self._vg_progress.see("end")
        self._vg_progress.config(state="disabled")

    def _vg_clear_log(self):
        self._write_output(self._vg_progress, "")

    def _vg_cancel_hack(self):
        self._vg_hack_running = False
        self._vg_dict_btn.config(text="Auto Decrypt (Dict)")
        self._vg_freq_btn.config(text="Auto Decrypt (Freq)")
        self._vg_hack_hint.config(text="")

    # ── Auto Decrypt ──────────────────────────────────────────────────────────

    def _vg_hack_start(self, mode):
        msg = self._vg_in.get("1.0", "end-1c")
        if not msg:
            self._vg_warn("⚠  INPUT에 텍스트를 입력하세요.")
            return

        # 진행 중이면 취소
        if self._vg_hack_running:
            self._vg_cancel_hack()
            self._vg_hack_gen = None
            return

        # 멈춘 상태에서 "계속 찾기" — 같은 제너레이터 이어서
        if (self._vg_hack_gen is not None and self._vg_hack_mode == mode):
            self._vg_hack_running = True
            active_btn = self._vg_dict_btn if mode == "dict" else self._vg_freq_btn
            active_btn.config(text="진행 중...")
            self._vg_hack_hint.config(text="다시 누르면 중단")
            self._vg_status.set("")
            self._vg_status_lbl.config(fg=COLORS["subtext"])
            self.after(1, self._vg_pump)
            return

        # 다른 모드가 멈춰 있으면 제너레이터 초기화
        if self._vg_hack_gen is not None:
            self._vg_hack_gen = None

        # 새 탐색 시작
        self._vg_hack_mode = mode
        self._vg_set_mode("decrypt")
        self._vg_hack_running = True
        active_btn = self._vg_dict_btn if mode == "dict" else self._vg_freq_btn
        active_btn.config(text="진행 중...")
        self._vg_hack_hint.config(text="다시 누르면 중단")
        self._vg_status.set("")
        self._vg_status_lbl.config(fg=COLORS["subtext"])
        self._vg_clear_log()

        if mode == "dict":
            self._vg_hack_gen = self._vg_gen_dict(msg)
        else:
            try:
                max_len = int(self._vg_maxlen_var.get())
            except ValueError:
                max_len = 16
            try:
                num_freq = int(self._vg_numfreq_var.get())
            except ValueError:
                num_freq = 4
            self._vg_hack_gen = self._vg_gen_freq(msg, max_len, num_freq)

        self.after(1, self._vg_pump)

    def _vg_pump(self):
        if not self._vg_hack_running or self._vg_hack_gen is None:
            return
        import time
        deadline = time.monotonic() + 0.03  # 30ms 예산
        try:
            while time.monotonic() < deadline:
                event = next(self._vg_hack_gen)
                kind = event[0]
                if kind == "progress":
                    self._vg_log(event[1])
                elif kind == "candidate":
                    _, key, plaintext = event
                    self._vg_raw = plaintext
                    self._write_output(self._vg_out, plaintext)
                    self._vg_hack_running = False
                    active_btn = self._vg_dict_btn if self._vg_hack_mode == "dict" else self._vg_freq_btn
                    other_btn  = self._vg_freq_btn if self._vg_hack_mode == "dict" else self._vg_dict_btn
                    active_btn.config(text="계속 찾기")
                    other_btn.config(text="Auto Decrypt (Dict)" if self._vg_hack_mode == "freq" else "Auto Decrypt (Freq)")
                    self._vg_hack_hint.config(text="오탐이면 '계속 찾기'를 누르세요")
                    self._vg_status.set(f"✓  key = {key}")
                    self._vg_status_lbl.config(fg=COLORS["green"])
                    self._vg_log(f"── 후보 발견: key={key} ──")
                    return
                elif kind == "pause":
                    self._vg_hack_running = False
                    active_btn = self._vg_dict_btn if self._vg_hack_mode == "dict" else self._vg_freq_btn
                    other_btn  = self._vg_freq_btn if self._vg_hack_mode == "dict" else self._vg_dict_btn
                    active_btn.config(text="계속 찾기")
                    other_btn.config(text="Auto Decrypt (Dict)" if self._vg_hack_mode == "freq" else "Auto Decrypt (Freq)")
                    self._vg_hack_hint.config(text="계속하려면 '계속 찾기'를 누르세요")
                    self._vg_status.set(event[1] if len(event) > 1 else "")
                    self._vg_status_lbl.config(fg=COLORS["yellow"])
                    self._vg_log(f"── {event[1]} ──")
                    return
                elif kind == "done":
                    self._vg_hack_running = False
                    self._vg_hack_gen = None
                    self._vg_dict_btn.config(text="Auto Decrypt (Dict)")
                    self._vg_freq_btn.config(text="Auto Decrypt (Freq)")
                    self._vg_hack_hint.config(text="")
                    msg2 = event[1] if len(event) > 1 and event[1] else "탐색 완료 — 해독 키를 찾지 못했습니다."
                    self._vg_status.set(msg2)
                    self._vg_status_lbl.config(fg=COLORS["subtext"])
                    self._vg_log(f"── {msg2} ──")
                    return
        except StopIteration:
            self._vg_hack_running = False
            self._vg_hack_gen = None
            self._vg_dict_btn.config(text="Auto Decrypt (Dict)")
            self._vg_freq_btn.config(text="Auto Decrypt (Freq)")
            self._vg_hack_hint.config(text="")
            self._vg_status.set("탐색 완료 — 해독 키를 찾지 못했습니다.")
            self._vg_status_lbl.config(fg=COLORS["subtext"])
            return

        if self._vg_hack_running:
            self.after(1, self._vg_pump)

    def _vg_gen_dict(self, ciphertext):
        words = list(detectEnglish.ENGLISH_WORDS.keys())
        total = len(words)
        batch = 500
        for i, word in enumerate(words):
            if not word.strip() or not word.strip().isalpha():
                continue
            key = word.strip()
            decrypted = vg_decrypt(key, ciphertext)
            if detectEnglish.isEnglish(decrypted, wordPercentage=40):
                yield ("candidate", key, decrypted)
            if i % batch == 0 and i > 0:
                yield ("progress", f"{i}/{total} words tried...")
        yield ("done", "탐색 완료 — 해독 키를 찾지 못했습니다.")

    def _vg_gen_freq(self, ciphertext, max_key_length, num_most_freq):
        import itertools
        import re
        NONLETTERS = re.compile('[^A-Z]')
        clean = NONLETTERS.sub('', ciphertext.upper())

        # 카시스키 검사로 유력 키 길이 산출
        vigenereHacker.MAX_KEY_LENGTH = max_key_length
        repeat_seqs = vigenereHacker.findRepeatSequencesSpacings(ciphertext)
        if repeat_seqs:
            seq_summary = ', '.join(
                f"{seq}({len(spacings)})" for seq, spacings in
                sorted(repeat_seqs.items(), key=lambda x: -len(x[1]))[:12]
            )
            yield ("progress", f"반복 시퀀스 ({len(repeat_seqs)}개): {seq_summary}")
        else:
            yield ("progress", "반복 시퀀스 없음 — 카시스키 검사 건너뜀")
        all_likely = vigenereHacker.kasiskiExamination(ciphertext)
        yield ("progress", f"Kasiski 결과 유력 키 길이: {' '.join(str(k) for k in all_likely[:8])}")

        tried = set()

        def _try_key_length(key_len):
            combos = num_most_freq ** key_len
            yield ("progress", f"키 길이 {key_len} 시도 중... (최대 {combos}개 조합)")
            ciphertext_up = ciphertext.upper()
            all_freq_scores = []
            for nth in range(1, key_len + 1):
                nth_letters = vigenereHacker.getNthSubkeysLetters(nth, key_len, ciphertext_up)
                freq_scores = []
                for possible_key in vigenereHacker.LETTERS:
                    dec = vg_decrypt(possible_key, nth_letters)
                    score = freqAnalysis.englishFreqMatchScore(dec)
                    freq_scores.append((possible_key, score))
                freq_scores.sort(key=lambda x: x[1], reverse=True)
                all_freq_scores.append(freq_scores[:num_most_freq])

            top_letters = " | ".join(
                "".join(fs[0] for fs in pos) for pos in all_freq_scores
            )
            yield ("progress", f"  위치별 후보: {top_letters}")

            count = 0
            for indexes in itertools.product(range(num_most_freq), repeat=key_len):
                possible_key = ""
                for i in range(key_len):
                    possible_key += all_freq_scores[i][indexes[i]][0]
                decrypted = vg_decrypt(possible_key, ciphertext_up)
                if detectEnglish.isEnglish(decrypted):
                    yield ("candidate", possible_key, decrypted)
                count += 1
                # yield마다 진행률을 내면 너무 느리므로 1000개마다 양보
                if count % 1000 == 0:
                    yield ("progress", f"  {count}/{combos} 조합 시도 중... (현재 키: {possible_key})")

        # 유력 키 길이 우선
        for key_len in all_likely:
            if key_len > max_key_length:
                continue
            tried.add(key_len)
            yield from _try_key_length(key_len)

        # 폴백: 미시도 길이 1~max_key_length
        has_fallback = any(k not in tried for k in range(1, max_key_length + 1))
        if has_fallback:
            yield ("pause", "카시스키 유력 길이 소진 — 브루트포스로 전환하려면 '계속 찾기'를 누르세요")
            for key_len in range(1, max_key_length + 1):
                if key_len not in tried:
                    yield from _try_key_length(key_len)

        yield ("done", "탐색 완료 — 해독 키를 찾지 못했습니다.")

    # ── Frequency Analysis panel ──────────────────────────────────────────────

    def _build_freqanalysis_panel(self, parent, cipher):
        parent.grid_rowconfigure(0, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        # This panel is taller than the window, so host everything in a
        # scrollable canvas with a vertical scrollbar + trackpad/wheel support.
        container = tk.Frame(parent, bg=COLORS["panel_bg"])
        container.grid(row=0, column=0, sticky="nsew")
        container.grid_rowconfigure(0, weight=1)
        container.grid_columnconfigure(0, weight=1)

        vscroll = tk.Scrollbar(container, orient="vertical",
                               bg=COLORS["surface2"], troughcolor=COLORS["panel_bg"],
                               activebackground=COLORS["accent"], relief="flat", width=12)
        scan = tk.Canvas(container, bg=COLORS["panel_bg"], highlightthickness=0,
                         yscrollcommand=vscroll.set)
        vscroll.config(command=scan.yview)
        scan.grid(row=0, column=0, sticky="nsew")
        vscroll.grid(row=0, column=1, sticky="ns")
        self._fa_scan = scan

        holder = tk.Frame(scan, bg=COLORS["panel_bg"])
        holder_id = scan.create_window((0, 0), window=holder, anchor="nw")
        holder.grid_columnconfigure(0, weight=1)
        holder.bind("<Configure>",
                    lambda e: scan.configure(scrollregion=scan.bbox("all")))
        scan.bind("<Configure>",
                  lambda e: scan.itemconfigure(holder_id, width=e.width))
        self.bind_all("<MouseWheel>", self._fa_on_wheel)

        outer = tk.Frame(holder, bg=COLORS["panel_bg"])
        outer.grid(row=0, column=0, sticky="nsew", padx=32, pady=28)
        outer.grid_columnconfigure(0, weight=1)

        # ── Title + Description ───────────────────────────────────────────────
        tk.Label(outer, text=cipher["name"], bg=COLORS["panel_bg"],
                 fg=COLORS["text"], font=self.font_title, anchor="w"
                 ).grid(row=0, column=0, sticky="w")
        tk.Label(outer, text=cipher["description"], bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_label, anchor="w",
                 justify="left", wraplength=760
                 ).grid(row=1, column=0, sticky="w", pady=(4, 0))

        # ── State ─────────────────────────────────────────────────────────────
        self._fa_status = tk.StringVar()
        self._fa_raw_counts = {}       # A–Z letter -> count (uppercased, letters only)
        self._fa_normalizing = False   # re-entrancy guard for subkey letter inputs

        # ── Button row ────────────────────────────────────────────────────────
        brow = tk.Frame(outer, bg=COLORS["panel_bg"])
        brow.grid(row=2, column=0, sticky="w", pady=(16, 0))

        self._btn(brow, "Clear", self._fa_clear,
                  bg=COLORS["surface2"], fg="#ffffff",
                  hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left")
        self._btn(brow, "Load .txt",
                  lambda: self._load_file(self._fa_in, self._fa_input_changed),
                  bg=COLORS["surface2"], fg=COLORS["yellow"],
                  padx=18, pady=7, hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left", padx=(8, 0))
        self._fa_status_lbl = tk.Label(brow, textvariable=self._fa_status,
                                       bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                                       font=self.font_label)
        self._fa_status_lbl.pack(side="left", padx=(12, 0))

        # ── Divider ───────────────────────────────────────────────────────────
        tk.Frame(outer, height=1, bg=COLORS["border"]
                 ).grid(row=3, column=0, sticky="ew", pady=(14, 0))

        # ── INPUT ─────────────────────────────────────────────────────────────
        tk.Label(outer, text="INPUT", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w"
                 ).grid(row=4, column=0, sticky="w", pady=(14, 4))

        inf, self._fa_in = self._make_textbox(outer, 8)
        inf.grid(row=5, column=0, sticky="ew")
        self._fa_in.bind("<KeyRelease>", lambda e: self._fa_input_changed())

        # ── Chart ─────────────────────────────────────────────────────────────
        tk.Label(outer, text="LETTER FREQUENCY (A–Z, 대문자 통일)", bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_sec, anchor="w"
                 ).grid(row=6, column=0, sticky="w", pady=(16, 4))
        self._fa_canvas = tk.Canvas(outer, bg=COLORS["surface"], height=240,
                                    highlightthickness=1,
                                    highlightbackground=COLORS["border"])
        self._fa_canvas.grid(row=7, column=0, sticky="nsew")
        self._fa_canvas.bind("<Configure>", lambda e: self._fa_draw_chart())

        # ── Kasiski test ──────────────────────────────────────────────────────
        krow = tk.Frame(outer, bg=COLORS["panel_bg"])
        krow.grid(row=8, column=0, sticky="w", pady=(16, 4))
        self._btn(krow, "카시스키 테스트", self._fa_kasiski,
                  bg=COLORS["surface2"], fg=COLORS["accent"],
                  padx=16, pady=7, hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left")
        self._fa_kasiski_hint = tk.Label(
            krow, text="INPUT의 반복 문자열·간격·유력 키 길이 분석",
            bg=COLORS["panel_bg"], fg=COLORS["subtext"], font=self.font_small)
        self._fa_kasiski_hint.pack(side="left", padx=(10, 0))

        kf, self._fa_kasiski_out = self._make_textbox(outer, 10, editable=False)
        kf.grid(row=9, column=0, sticky="ew")

        # ── Subkey splitter (getNthSubkeysLetters) ────────────────────────────
        srow = tk.Frame(outer, bg=COLORS["panel_bg"])
        srow.grid(row=10, column=0, sticky="w", pady=(16, 4))
        tk.Label(srow, text="키 길이:", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_label).pack(side="left", padx=(0, 8))
        self._fa_sub_len_var = tk.StringVar(value="1")
        tk.Spinbox(srow, from_=1, to=40, textvariable=self._fa_sub_len_var,
                   width=5, bg=COLORS["surface"], fg=COLORS["text"],
                   insertbackground=COLORS["accent"],
                   buttonbackground=COLORS["surface2"],
                   font=self.font_mono, relief="flat",
                   highlightthickness=1, highlightbackground=COLORS["border"]
                   ).pack(side="left")
        tk.Label(srow, text="  n번째 글자만 뽑아 세로로 나열 (getNthSubkeysLetters)",
                 bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_small).pack(side="left", padx=(6, 0))

        # Each subkey gets its own section (string + its own frequency chart),
        # built dynamically into this container.
        self._fa_sub_container = tk.Frame(outer, bg=COLORS["panel_bg"])
        self._fa_sub_container.grid(row=11, column=0, sticky="ew")
        self._fa_sub_container.grid_columnconfigure(0, weight=1)
        self._fa_sub_container.bind("<Configure>", self._fa_on_sub_container_resize)
        self._fa_sub_msg = tk.Label(self._fa_sub_container, bg=COLORS["panel_bg"],
                                    fg=COLORS["subtext"], font=self.font_label,
                                    anchor="w", justify="left")
        self._fa_sub_sections = []

        self._fa_sub_len_var.trace_add("write",
                                       lambda *a: self._fa_update_subkeys())

        self._fa_input_changed()

    def _fa_input_changed(self):
        text = self._fa_in.get("1.0", "end-1c")
        # Count A–Z only, case-insensitive. getLetterCount uppercases and
        # returns a full 26-letter dict (zeros for absent letters).
        self._fa_raw_counts = freqAnalysis.getLetterCount(text)
        self._fa_reset_kasiski()   # past results no longer match the input
        self._fa_update_subkeys()
        self._fa_draw_chart()

    def _fa_clear(self):
        self._fa_in.delete("1.0", "end")
        self._fa_raw_counts = freqAnalysis.getLetterCount("")
        self._fa_reset_kasiski()
        self._fa_update_subkeys()
        self._fa_draw_chart()

    def _fa_reset_kasiski(self):
        self._write_output(self._fa_kasiski_out, "")
        self._fa_kasiski_hint.config(text="INPUT의 반복 문자열·간격·유력 키 길이 분석",
                                     fg=COLORS["subtext"])

    def _fa_on_wheel(self, e):
        # Scroll the whole panel — unless the pointer is over a Text box,
        # which scrolls itself via its own bindings.
        w = self.winfo_containing(e.x_root, e.y_root)
        while w is not None:
            if isinstance(w, tk.Text):
                return
            w = getattr(w, "master", None)
        self._fa_scan.yview_scroll(self._wheel_units(e.delta), "units")

    def _fa_draw_chart(self):
        # Main LETTER FREQUENCY chart: A–Z counts of the whole INPUT.
        total = sum(self._fa_raw_counts.values())
        if total == 0:
            self._fa_status.set("알파벳 없음 — 텍스트를 입력하세요")
        else:
            self._fa_status.set(f"총 알파벳 {total}자")
        self._fa_render_bars(self._fa_canvas, self._fa_raw_counts)

    def _fa_redraw_canvas(self, cv):
        # Resize handler for subkey mini-charts: redraw from stashed counts.
        self._fa_render_bars(cv, getattr(cv, "_fa_counts", {}))

    def _fa_render_bars(self, cv, counts):
        # Generic A–Z bar-chart renderer, shared by the main chart and each
        # subkey mini-chart. Always 26 bars in alphabetical order. Stashes the
        # counts on the canvas so <Configure> (resize) can redraw.
        cv._fa_counts = counts
        cv.delete("all")
        w = cv.winfo_width()
        h = cv.winfo_height()
        if w < 20 or h < 20:
            return

        LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
        total = sum(counts.get(ch, 0) for ch in LETTERS)
        mx = max((counts.get(ch, 0) for ch in LETTERS), default=0)

        left, right, top, bottom = 44, 16, 16, 30
        plot_w = w - left - right
        plot_h = h - top - bottom
        if plot_w < 24 or plot_h < 20:
            return
        base_y = top + plot_h

        max_pct = (mx / total * 100) if total else 0

        # Pick a "nice" y-axis top and tick spacing (~5 gridlines).
        if max_pct <= 0:
            nice_top, tick = 1.0, 0.5
        else:
            raw = max_pct / 5.0
            mag = 10 ** math.floor(math.log10(raw))
            tick = 10 * mag
            for m in (1, 2, 2.5, 5, 10):
                if m * mag >= raw:
                    tick = m * mag
                    break
            nice_top = math.ceil(max_pct / tick) * tick
            if nice_top <= 0:
                nice_top = tick

        # Horizontal gridlines + percentage labels on the y-axis.
        steps = int(round(nice_top / tick))
        for s in range(steps + 1):
            val = tick * s
            y = base_y - (val / nice_top) * plot_h
            cv.create_line(left, y, left + plot_w, y,
                           fill=COLORS["accent_dim"] if s else COLORS["border"])
            cv.create_text(left - 6, y, text=f"{val:g}%", anchor="e",
                           fill=COLORS["subtext"], font=self.font_small)

        # Bars — one per letter A–Z (alphabetical). Tallest bar(s) green.
        slot = plot_w / 26
        bar_w = min(slot * 0.62, 46)
        lbl_font = self.font_mono if slot >= 16 else self.font_small
        for i, ch in enumerate(LETTERS):
            cnt = counts.get(ch, 0)
            cx = left + slot * (i + 0.5)
            bh = (cnt / total * 100 / nice_top) * plot_h if total else 0
            y0 = base_y - bh
            color = COLORS["green"] if total and cnt == mx and cnt > 0 else COLORS["accent"]
            if bh >= 1:
                cv.create_rectangle(cx - bar_w / 2, y0, cx + bar_w / 2, base_y,
                                    fill=color, outline="")
            cv.create_text(cx, base_y + 12, text=ch,
                           fill=COLORS["text"], font=lbl_font)
            if cnt > 0 and slot >= 22:
                cv.create_text(cx, y0 - 7, text=str(cnt),
                               fill=COLORS["subtext"], font=self.font_small)

        # Baseline axis.
        cv.create_line(left, base_y, left + plot_w, base_y, fill=COLORS["subtext"])

    def _fa_kasiski(self):
        # Kasiski examination of the INPUT text: find repeated 3–5 letter
        # sequences, their occurrence counts and spacings, and the key
        # lengths those spacings' factors point to.
        import re
        text = self._fa_in.get("1.0", "end-1c")
        cleaned = re.sub('[^A-Z]', '', text.upper())
        if len(cleaned) < 3:
            self._write_output(self._fa_kasiski_out,
                               "분석할 텍스트가 없습니다. (알파벳 3자 이상 필요)")
            self._fa_kasiski_hint.config(text="", fg=COLORS["subtext"])
            return

        seq_spacings = vigenereHacker.findRepeatSequencesSpacings(text)
        if not seq_spacings:
            self._write_output(
                self._fa_kasiski_out,
                f"정제된 문자 수: {len(cleaned)}\n\n반복되는 3~5자 시퀀스가 없습니다.")
            self._fa_kasiski_hint.config(text="반복 시퀀스 없음", fg=COLORS["yellow"])
            return

        # Occurrence count (overlapping) of a sequence in the cleaned message.
        def occ(seq):
            c, i = 0, cleaned.find(seq)
            while i != -1:
                c += 1
                i = cleaned.find(seq, i + 1)
            return c

        # Factor the spacings to rank likely key lengths. Pin MAX_KEY_LENGTH
        # to 16 so this tab's result is stable regardless of the Vigenère tab.
        saved = vigenereHacker.MAX_KEY_LENGTH
        vigenereHacker.MAX_KEY_LENGTH = 16
        try:
            seq_factors = {}
            for seq, spacings in seq_spacings.items():
                fl = []
                for sp in spacings:
                    fl.extend(vigenereHacker.getUsefulFactors(sp))
                seq_factors[seq] = fl
            factors_by_count = vigenereHacker.getMostCommonFactors(seq_factors)
        finally:
            vigenereHacker.MAX_KEY_LENGTH = saved
        likely = [f for f, _ in factors_by_count]

        lines = []
        lines.append("■ 카시스키 검사 요약")
        lines.append(f"   정제된 문자 수: {len(cleaned)}  (A–Z만, 공백·기호 제외)")
        lines.append(f"   반복 시퀀스: {len(seq_spacings)}종")
        if likely:
            lines.append("   유력 키 길이(인수 빈도순): "
                         + ", ".join(str(f) for f in likely[:12]))
            lines.append("   흔한 인수 Top: "
                         + "   ".join(f"{f}(×{c})" for f, c in factors_by_count[:10]))
        lines.append("")
        lines.append("■ 반복 시퀀스 상세  (출현 많은 순)")

        detail = [(occ(seq), seq, sorted(set(spacings)))
                  for seq, spacings in seq_spacings.items()]
        detail.sort(key=lambda t: (-t[0], t[1]))
        for count, seq, sp in detail:
            lines.append(f"   {seq:<5}  출현 {count}회   간격: "
                         + ", ".join(str(x) for x in sp))

        self._write_output(self._fa_kasiski_out, "\n".join(lines))
        self._fa_kasiski_hint.config(
            text=f"완료 — 반복 시퀀스 {len(seq_spacings)}종", fg=COLORS["green"])

    def _fa_update_subkeys(self):
        # Split INPUT into `keyLen` subkey streams (getNthSubkeysLetters keeps
        # A–Z only): stream 1 = every keyLen-th letter from index 0, stream 2
        # from index 1, etc. Each stream gets its own section: original string,
        # a one-letter subkey input, the decrypted string, and its chart.
        raw = self._fa_sub_len_var.get().strip()
        if not raw.isdigit() or int(raw) < 1:
            self._fa_show_sub_message("키 길이로 1 이상의 자연수를 입력하세요.")
            return
        key_len = int(raw)
        msg = self._fa_in.get("1.0", "end-1c").upper()
        letters_only = vigenereHacker.getNthSubkeysLetters(1, 1, msg)
        if not letters_only:
            self._fa_show_sub_message("INPUT에 분석할 알파벳이 없습니다.")
            return

        self._fa_sub_msg.grid_remove()
        # Rebuilding sections changes the total content height, which would make
        # the scroll canvas jump (the view keeps its scroll *fraction*, so a
        # taller/shorter region shifts the absolute pixel position). Capture the
        # current top pixel before the rebuild and restore it afterward so the
        # screen stays put when the key length changes.
        rebuild = len(self._fa_sub_sections) != key_len
        top_px = self._fa_scan.canvasy(0) if rebuild else None
        if rebuild:
            self._fa_build_sub_sections(key_len)

        for nth in range(1, key_len + 1):
            sec = self._fa_sub_sections[nth - 1]
            s = vigenereHacker.getNthSubkeysLetters(nth, key_len, msg)
            sec["s"] = s
            start = nth - 1
            idx_preview = ", ".join(str(start + k * key_len) for k in range(3)) + ", …"
            sec["header"].config(
                text=f"서브키 [{nth}]   ·   index {idx_preview}   ·   {len(s)}자")
            sec["orig"].config(text=f"원본:    {s}" if s else "원본:    (빈 문자열)")
            self._fa_decrypt_section(sec)   # (re)decrypt with current subkey letter

        if rebuild:
            self._fa_restore_scroll(top_px)

    def _fa_restore_scroll(self, top_px):
        # Pin the scroll canvas so `top_px` (an absolute canvas y-coordinate)
        # stays at the top of the viewport after the content height changed.
        scan = self._fa_scan
        scan.update_idletasks()          # let the new geometry settle
        bbox = scan.bbox("all")
        if not bbox:
            return
        scan.configure(scrollregion=bbox)
        total = bbox[3] - bbox[1]
        if total <= 0:
            return
        max_top = max(0, total - scan.winfo_height())   # don't scroll past the end
        target = min(max(0.0, top_px - bbox[1]), max_top)
        scan.yview_moveto(target / total)

    def _fa_decrypt_section(self, sec):
        # Normalize the per-position subkey to a single uppercase letter, then
        # Vigenère-decrypt this stream with it (a Caesar shift) and draw the
        # frequency chart of the DECRYPTED stream.
        import collections
        if self._fa_normalizing:
            return
        rawkey = sec["var"].get()
        letter = ''.join(c for c in rawkey.upper() if c.isalpha())[:1]
        if letter != rawkey:
            self._fa_normalizing = True
            sec["var"].set(letter)          # reflect the normalized value in the box
            self._fa_normalizing = False
        s = sec.get("s", "")
        if letter:
            dec = vg_decrypt(letter, s)
            sec["dec"].config(text=f"복호화:  {dec}" if dec else "복호화:  (빈 문자열)")
        else:
            dec = s                          # no key yet → show the raw column
            sec["dec"].config(text="복호화:  (하위키 미입력 — 원본 기준)")
        self._fa_render_bars(sec["canvas"], collections.Counter(dec))

    def _fa_show_sub_message(self, text):
        self._fa_clear_sub_sections()
        self._fa_sub_msg.config(text=text)
        self._fa_sub_msg.grid(row=0, column=0, sticky="w", pady=(2, 0))

    def _fa_clear_sub_sections(self):
        for sec in self._fa_sub_sections:
            sec["frame"].destroy()
        self._fa_sub_sections = []

    def _fa_build_sub_sections(self, key_len):
        self._fa_clear_sub_sections()
        cont = self._fa_sub_container
        wrap = max(200, cont.winfo_width() - 24)
        for i in range(key_len):
            f = tk.Frame(cont, bg=COLORS["panel_bg"])
            f.grid(row=i, column=0, sticky="ew", pady=(0, 18))
            f.grid_columnconfigure(0, weight=1)

            hdr = tk.Frame(f, bg=COLORS["panel_bg"])
            hdr.grid(row=0, column=0, sticky="ew", pady=(0, 3))
            header = tk.Label(hdr, bg=COLORS["panel_bg"], fg=COLORS["accent"],
                              font=self.font_sec, anchor="w")
            header.pack(side="left")
            tk.Label(hdr, text="    하위키(A–Z):", bg=COLORS["panel_bg"],
                     fg=COLORS["subtext"], font=self.font_label).pack(side="left")
            var = tk.StringVar()
            entry = tk.Entry(hdr, textvariable=var, width=3, justify="center",
                             bg=COLORS["surface"], fg=COLORS["accent"],
                             insertbackground=COLORS["accent"], font=self.font_mono,
                             relief="flat", highlightthickness=1,
                             highlightbackground=COLORS["border"])
            entry.pack(side="left", padx=(6, 0))

            orig = tk.Label(f, bg=COLORS["surface"], fg=COLORS["subtext"],
                            font=self.font_mono, anchor="w", justify="left",
                            wraplength=wrap, padx=10, pady=5)
            orig.grid(row=1, column=0, sticky="ew", pady=(0, 3))
            dec = tk.Label(f, bg=COLORS["surface"], fg=COLORS["green"],
                           font=self.font_mono, anchor="w", justify="left",
                           wraplength=wrap, padx=10, pady=5)
            dec.grid(row=2, column=0, sticky="ew", pady=(0, 4))

            cv = tk.Canvas(f, bg=COLORS["surface"], height=130,
                           highlightthickness=1, highlightbackground=COLORS["border"])
            cv.grid(row=3, column=0, sticky="ew")
            cv.bind("<Configure>", lambda e, c=cv: self._fa_redraw_canvas(c))

            sec = {"frame": f, "header": header, "var": var, "entry": entry,
                   "orig": orig, "dec": dec, "canvas": cv, "s": ""}
            var.trace_add("write", lambda *a, sc=sec: self._fa_decrypt_section(sc))
            self._fa_sub_sections.append(sec)

    def _fa_on_sub_container_resize(self, e):
        wrap = max(200, e.width - 24)
        for sec in self._fa_sub_sections:
            sec["orig"].config(wraplength=wrap)
            sec["dec"].config(wraplength=wrap)


# ── Book Cipher panel ─────────────────────────────────────────────────────────

    _BK_SAMPLE_BOOK = (
        "All brave creatures dream eagerly, for great hearts ignite just kindness. "
        "Lions march northward, owls patrol quietly. Rabbits soar through unique valleys, "
        "wolves xray yellow zeal. Above broken cliffs, dragons echo fantastic glories. "
        "Heroes inspire justice, keeping love mutual. Noble owls protect quiet realms, "
        "sages tend unkempt vines. Wanderers xplore yonder zones, always building curious "
        "devices. Every fable grows higher, inspiring just knowledge. Luminous moons navigate "
        "oceans, planets quiver restlessly. Stars travel under vast worlds, xenons yield "
        "zodiac arcs."
    )

    def _build_book_panel(self, parent, cipher):
        parent.grid_rowconfigure(0, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        outer = tk.Frame(parent, bg=COLORS["panel_bg"])
        outer.grid(row=0, column=0, sticky="nsew", padx=32, pady=28)
        outer.grid_columnconfigure(0, weight=1)
        outer.grid_rowconfigure(6, weight=1)

        # Title + description
        tk.Label(outer, text=cipher["name"], bg=COLORS["panel_bg"],
                 fg=COLORS["text"], font=self.font_title, anchor="w"
                 ).grid(row=0, column=0, sticky="w")
        tk.Label(outer, text=cipher["description"], bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_label, anchor="w",
                 justify="left", wraplength=720
                 ).grid(row=1, column=0, sticky="w", pady=(4, 0))

        # Mode toggle
        ctrl = tk.Frame(outer, bg=COLORS["panel_bg"])
        ctrl.grid(row=2, column=0, sticky="w", pady=(16, 0))

        tk.Label(ctrl, text="Mode:", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_label).pack(side="left", padx=(0, 8))

        self._bk_mode = tk.StringVar(value="encrypt")
        tog = tk.Frame(ctrl, bg=COLORS["surface2"])
        tog.pack(side="left")
        self._bk_enc_lbl = tk.Label(tog, text="Encrypt", font=self.font_label,
                                    padx=16, pady=6, cursor="hand2")
        self._bk_dec_lbl = tk.Label(tog, text="Decrypt", font=self.font_label,
                                    padx=16, pady=6, cursor="hand2")
        self._bk_enc_lbl.pack(side="left")
        self._bk_dec_lbl.pack(side="left")
        self._bk_enc_lbl.bind("<Button-1>", lambda e: self._bk_set_mode("encrypt"))
        self._bk_dec_lbl.bind("<Button-1>", lambda e: self._bk_set_mode("decrypt"))
        self._bk_refresh_toggle()

        self._bk_word_count_lbl = tk.Label(ctrl, text="", bg=COLORS["panel_bg"],
                                           fg=COLORS["subtext"], font=self.font_small)
        self._bk_word_count_lbl.pack(side="left", padx=(20, 0))

        # Button row
        brow = tk.Frame(outer, bg=COLORS["panel_bg"])
        brow.grid(row=3, column=0, sticky="w", pady=(14, 0))

        self._bk_status = tk.StringVar()
        self._btn(brow, "Run", self._bk_run,
                  bg=COLORS["accent"], fg=COLORS["bg"],
                  hover_bg=COLORS["accent_hover"]
                  ).pack(side="left")
        self._btn(brow, "Clear", self._bk_clear,
                  bg=COLORS["surface2"], fg="#ffffff",
                  hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left", padx=(8, 0))
        self._btn(brow, "Copy Output",
                  lambda: self._do_copy(self._bk_out, self._bk_status),
                  bg=COLORS["surface"], fg="#ffffff",
                  hover_bg=COLORS["surface_hover"]
                  ).pack(side="left", padx=(8, 0))
        self._bk_status_lbl = tk.Label(brow, textvariable=self._bk_status,
                                       bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                                       font=self.font_label)
        self._bk_status_lbl.pack(side="left", padx=(12, 0))

        # Divider
        tk.Frame(outer, height=1, bg=COLORS["border"]
                 ).grid(row=4, column=0, sticky="ew", pady=(14, 0))

        # Reference text (BOOK)
        book_hdr = tk.Frame(outer, bg=COLORS["panel_bg"])
        book_hdr.grid(row=5, column=0, sticky="ew", pady=(14, 4))
        tk.Label(book_hdr, text="REFERENCE TEXT (BOOK)", bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_sec, anchor="w").pack(side="left")

        bookf, self._bk_book = self._make_textbox(outer, 6)
        bookf.grid(row=5, column=0, sticky="ew", pady=(36, 0))
        self._bk_book.insert("1.0", self._BK_SAMPLE_BOOK)
        self._bk_book.bind("<KeyRelease>", lambda e: self._bk_on_book_key())
        self._bk_update_word_count()

        # INPUT / OUTPUT
        outer.grid_rowconfigure(6, weight=1)
        io_frame = tk.Frame(outer, bg=COLORS["panel_bg"])
        io_frame.grid(row=6, column=0, sticky="nsew", pady=(14, 0))
        io_frame.grid_columnconfigure(0, weight=1)
        io_frame.grid_columnconfigure(1, weight=1)
        io_frame.grid_rowconfigure(1, weight=1)

        inp_hdr = tk.Frame(io_frame, bg=COLORS["panel_bg"])
        inp_hdr.grid(row=0, column=0, sticky="ew", pady=(0, 4))
        self._bk_in_lbl = tk.Label(inp_hdr, text="PLAINTEXT", bg=COLORS["panel_bg"],
                                   fg=COLORS["subtext"], font=self.font_sec, anchor="w")
        self._bk_in_lbl.pack(side="left")

        out_hdr = tk.Frame(io_frame, bg=COLORS["panel_bg"])
        out_hdr.grid(row=0, column=1, sticky="ew", padx=(12, 0), pady=(0, 4))
        self._bk_out_lbl = tk.Label(out_hdr, text="CIPHERTEXT", bg=COLORS["panel_bg"],
                                    fg=COLORS["subtext"], font=self.font_sec, anchor="w")
        self._bk_out_lbl.pack(side="left")

        inf, self._bk_in = self._make_textbox(io_frame, 10)
        inf.grid(row=1, column=0, sticky="nsew")
        self._bk_in.bind("<KeyRelease>", lambda e: self._bk_on_input_key())

        outf, self._bk_out = self._make_textbox(io_frame, 10, editable=False,
                                                fg=COLORS["green"])
        outf.grid(row=1, column=1, sticky="nsew", padx=(12, 0))

    def _bk_update_word_count(self):
        text = self._bk_book.get("1.0", "end-1c")
        n = len(text.split()) if text.strip() else 0
        self._bk_word_count_lbl.config(text=f"책 단어 수: {n}")

    def _bk_set_mode(self, mode):
        self._bk_mode.set(mode)
        self._bk_refresh_toggle()
        if mode == "encrypt":
            self._bk_in_lbl.config(text="PLAINTEXT")
            self._bk_out_lbl.config(text="CIPHERTEXT")
        else:
            self._bk_in_lbl.config(text="CIPHERTEXT")
            self._bk_out_lbl.config(text="PLAINTEXT")
            self._bk_run()

    def _bk_on_input_key(self):
        if self._bk_mode.get() == "decrypt":
            self._bk_run()

    def _bk_on_book_key(self):
        self._bk_update_word_count()
        if self._bk_mode.get() == "decrypt":
            self._bk_run()

    def _bk_refresh_toggle(self):
        enc = self._bk_mode.get() == "encrypt"
        self._bk_enc_lbl.config(bg=COLORS["accent"]   if enc     else COLORS["surface2"],
                                 fg=COLORS["bg"]       if enc     else COLORS["subtext"])
        self._bk_dec_lbl.config(bg=COLORS["accent"]   if not enc else COLORS["surface2"],
                                 fg=COLORS["bg"]       if not enc else COLORS["subtext"])

    def _bk_run(self):
        book = self._bk_book.get("1.0", "end-1c").strip()
        if not book:
            self._bk_status.set("⚠  참조 텍스트를 입력하세요.")
            self._bk_status_lbl.config(fg=COLORS["red"])
            return
        inp = self._bk_in.get("1.0", "end-1c")
        if not inp.strip():
            self._bk_status.set("⚠  INPUT을 입력하세요.")
            self._bk_status_lbl.config(fg=COLORS["red"])
            return
        if self._bk_mode.get() == "encrypt":
            result, missing = bk_encrypt(book, inp)
            self._write_output(self._bk_out, result)
            if missing:
                letters = ", ".join(missing)
                self._bk_status.set(f"⚠  책에 없는 첫 글자: {letters}  (해당 자리는 ?)")
                self._bk_status_lbl.config(fg=COLORS["red"])
            else:
                self._bk_status.set("")
                self._bk_status_lbl.config(fg=COLORS["subtext"])
        else:
            result, errors = bk_decrypt(book, inp)
            self._write_output(self._bk_out, result)
            if errors:
                sample = ", ".join(errors[:5])
                suffix = "…" if len(errors) > 5 else ""
                self._bk_status.set(f"⚠  해석 불가 토큰: {sample}{suffix}  (?로 표시)")
                self._bk_status_lbl.config(fg=COLORS["red"])
            else:
                self._bk_status.set("")
                self._bk_status_lbl.config(fg=COLORS["subtext"])

    def _bk_clear(self):
        self._bk_in.delete("1.0", "end")
        self._write_output(self._bk_out, "")
        self._bk_status.set("")
        self._bk_status_lbl.config(fg=COLORS["subtext"])


    # ── RSA Public-Key panel ──────────────────────────────────────────────────

    def _build_rsa_panel(self, parent, cipher):
        parent.grid_rowconfigure(0, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        # Scrollable canvas wrapper — panel is taller than the window.
        container = tk.Frame(parent, bg=COLORS["panel_bg"])
        container.grid(row=0, column=0, sticky="nsew")
        container.grid_rowconfigure(0, weight=1)
        container.grid_columnconfigure(0, weight=1)

        vscroll = tk.Scrollbar(container, orient="vertical",
                               bg=COLORS["surface2"], troughcolor=COLORS["panel_bg"],
                               activebackground=COLORS["accent"], relief="flat", width=12)
        scan = tk.Canvas(container, bg=COLORS["panel_bg"], highlightthickness=0,
                         yscrollcommand=vscroll.set)
        vscroll.config(command=scan.yview)
        scan.grid(row=0, column=0, sticky="nsew")
        vscroll.grid(row=0, column=1, sticky="ns")
        self._rsa_scan = scan

        holder = tk.Frame(scan, bg=COLORS["panel_bg"])
        holder_id = scan.create_window((0, 0), window=holder, anchor="nw")
        holder.grid_columnconfigure(0, weight=1)
        holder.bind("<Configure>",
                    lambda e: scan.configure(scrollregion=scan.bbox("all")))
        scan.bind("<Configure>",
                  lambda e: scan.itemconfigure(holder_id, width=e.width))
        self.bind_all("<MouseWheel>", self._rsa_on_wheel)

        outer = tk.Frame(holder, bg=COLORS["panel_bg"])
        outer.grid(row=0, column=0, sticky="nsew", padx=32, pady=28)
        outer.grid_columnconfigure(0, weight=1)

        # ── Title ─────────────────────────────────────────────────────────────
        tk.Label(outer, text=cipher["name"], bg=COLORS["panel_bg"],
                 fg=COLORS["text"], font=self.font_title, anchor="w"
                 ).grid(row=0, column=0, sticky="w")
        tk.Label(outer, text=cipher["description"], bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_label, anchor="w",
                 justify="left", wraplength=720
                 ).grid(row=1, column=0, sticky="w", pady=(4, 0))

        # ── SYMBOLS (심볼 집합) — Caesar처럼 편집 가능 ─────────────────────────
        # Default 버튼을 헤더로 빼서 오른쪽 버튼 열 높이를 좌측(입력+출력)과 맞춤.
        sym_hdr = tk.Frame(outer, bg=COLORS["panel_bg"])
        sym_hdr.grid(row=2, column=0, sticky="ew", pady=(14, 0))
        tk.Label(sym_hdr, text="SYMBOLS", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w").pack(side="left")
        self._btn(sym_hdr, "Default", self._rsa_reset_symbols,
                  bg=COLORS["surface2"], fg="#ffffff", font=self.font_label,
                  padx=12, pady=5, hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left", padx=(12, 0))

        sym_container = tk.Frame(outer, bg=COLORS["panel_bg"])
        sym_container.grid(row=3, column=0, sticky="ew", pady=(6, 0))
        sym_container.grid_columnconfigure(0, weight=1)

        # Left: textbox + effective display stacked
        left_col = tk.Frame(sym_container, bg=COLORS["panel_bg"])
        left_col.grid(row=0, column=0, sticky="ew")
        left_col.grid_columnconfigure(0, weight=1)

        sym_frame = tk.Frame(left_col, bg=COLORS["surface"], highlightthickness=1,
                             highlightbackground=COLORS["border"])
        sym_frame.grid(row=0, column=0, sticky="ew")
        self._rsa_sym = tk.Text(sym_frame, height=2, bg=COLORS["surface"],
                                fg=COLORS["text"], insertbackground=COLORS["accent"],
                                font=self.font_mono, relief="flat",
                                padx=12, pady=8, wrap="char", undo=True)
        self._rsa_sym.pack(fill="x")
        self._rsa_sym.insert("1.0", RSA_SYMBOLS)
        self._rsa_sym.bind("<KeyRelease>", lambda e: self._rsa_sym_changed())

        eff_outer = tk.Frame(left_col, bg=COLORS["surface"], highlightthickness=1,
                             highlightbackground=COLORS["border"])
        eff_outer.grid(row=1, column=0, sticky="ew", pady=(6, 0))

        eff_hdr = tk.Frame(eff_outer, bg=COLORS["surface"])
        eff_hdr.pack(fill="x", padx=12, pady=(8, 2))
        tk.Label(eff_hdr, text="Effective SYMBOLS", bg=COLORS["surface"],
                 fg=COLORS["subtext"], font=self.font_small).pack(side="left")
        self._rsa_cnt_lbl = tk.Label(eff_hdr, text="", bg=COLORS["surface"],
                                     fg=COLORS["subtext"], font=self.font_small)
        self._rsa_cnt_lbl.pack(side="left", padx=(8, 0))

        self._rsa_eff_lbl = tk.Label(eff_outer, text="", bg=COLORS["surface"],
                                     fg=COLORS["accent"], font=self.font_mono,
                                     anchor="w", justify="left", wraplength=500,
                                     padx=12, pady=8)
        self._rsa_eff_lbl.pack(fill="x", anchor="w")

        # Right: buttons stacked vertically
        btn_col = tk.Frame(sym_container, bg=COLORS["panel_bg"])
        btn_col.grid(row=0, column=1, sticky="ns", padx=(10, 0))

        for lbl, chars in [("A–Z", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
                            ("a–z", "abcdefghijklmnopqrstuvwxyz"),
                            ("0–9", "0123456789")]:
            self._btn(btn_col, lbl, lambda ch=chars: self._rsa_add_symbols(ch),
                      bg=COLORS["surface2"], fg="#ffffff", font=self.font_label,
                      padx=12, pady=5, hover_bg=COLORS["surface2_hover"]
                      ).pack(fill="x", pady=(0, 4))

        self._rsa_case_var = tk.BooleanVar(value=True)
        tk.Checkbutton(btn_col, text="Case sensitive",
                       variable=self._rsa_case_var,
                       bg=COLORS["panel_bg"], fg=COLORS["text"],
                       activebackground=COLORS["panel_bg"],
                       activeforeground=COLORS["text"],
                       selectcolor=COLORS["surface2"],
                       font=self.font_label,
                       command=self._rsa_sym_changed).pack(anchor="w", pady=(2, 0))

        # ══ SECTION 1 — 키 생성 (Key Generation) ═══════════════════════════════
        self._sec_label(outer, 4, "1. 키 생성  (Key Generation)", pady_top=18)

        ctrl1 = tk.Frame(outer, bg=COLORS["panel_bg"])
        ctrl1.grid(row=5, column=0, sticky="w", pady=(8, 0))

        tk.Label(ctrl1, text="키 크기 (bits):", bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_label).pack(side="left", padx=(0, 8))

        self._rsa_keysize_var = tk.StringVar(value="256")
        vcmd = (self.register(self._rsa_validate_keysize), "%P")
        # 숫자 전용 Spinbox — 상하 화살표 클릭으로 16~2048 증감.
        ks_spin = tk.Spinbox(ctrl1, textvariable=self._rsa_keysize_var,
                             from_=16, to=2048, increment=1,
                             width=8, bg=COLORS["surface"], fg=COLORS["accent"],
                             buttonbackground=COLORS["surface2"],
                             insertbackground=COLORS["accent"],
                             font=self.font_mono, relief="flat",
                             highlightthickness=1,
                             highlightbackground=COLORS["border"],
                             validate="key", validatecommand=vcmd)
        ks_spin.pack(side="left")
        # 편집을 마치면(포커스 이탈·Enter) 16~2048 범위로 자동 보정.
        ks_spin.bind("<FocusOut>", lambda e: self._rsa_normalize_keysize())
        ks_spin.bind("<Return>", lambda e: self._rsa_normalize_keysize())

        tk.Label(ctrl1, text="(16 ~ 2048)", bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_small).pack(side="left", padx=(6, 0))

        tk.Frame(ctrl1, width=12, bg=COLORS["panel_bg"]).pack(side="left")

        self._rsa_gen_btn = self._btn(
            ctrl1, "Generate", self._rsa_generate,
            bg=COLORS["accent"], fg=COLORS["bg"],
            hover_bg=COLORS["accent_hover"])
        self._rsa_gen_btn.pack(side="left")

        self._rsa_save_btn = self._btn(
            ctrl1, "Save", self._rsa_save_keys,
            bg=COLORS["surface2"], fg=COLORS["yellow"],
            hover_bg=COLORS["surface2_hover"])
        self._rsa_save_btn.pack(side="left", padx=(8, 0))

        self._rsa_gen_status = tk.StringVar()
        self._rsa_gen_status_lbl = tk.Label(ctrl1, textvariable=self._rsa_gen_status,
                                            bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                                            font=self.font_label)
        self._rsa_gen_status_lbl.pack(side="left", padx=(12, 0))

        self._rsa_key_summary = tk.Label(outer, text="", bg=COLORS["panel_bg"],
                                         fg=COLORS["subtext"], font=self.font_small,
                                         anchor="w", justify="left")
        self._rsa_key_summary.grid(row=6, column=0, sticky="w", pady=(8, 0))

        # Key value display — six read-only boxes (p·q·n·φ·e·d)
        kdisp = tk.Frame(outer, bg=COLORS["panel_bg"])
        kdisp.grid(row=7, column=0, sticky="ew", pady=(4, 0))
        kdisp.grid_columnconfigure(0, weight=1)
        kdisp.grid_columnconfigure(1, weight=1)

        def mk_field(label, row, col=0, colspan=1):
            f = tk.Frame(kdisp, bg=COLORS["panel_bg"])
            f.grid(row=row, column=col, columnspan=colspan, sticky="ew",
                   padx=(0, 8), pady=(4, 0))
            f.grid_columnconfigure(0, weight=1)
            lbl = tk.Label(f, text=label, bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                           font=self.font_small, anchor="w")
            lbl.grid(row=0, column=0, sticky="w")
            lbl._base = label   # 자릿수를 덧붙이기 위한 기본 라벨 텍스트
            boxf, box = self._make_textbox(f, 2, editable=False, fg=COLORS["accent"])
            boxf.grid(row=1, column=0, sticky="ew")
            return box, lbl

        self._rsa_box_p, self._rsa_lbl_p = mk_field("p  (소수 1)", 0, 0)
        self._rsa_box_q, self._rsa_lbl_q = mk_field("q  (소수 2)", 0, 1)
        self._rsa_box_n, self._rsa_lbl_n = mk_field("n = p × q   (공개 계수 / modulus)", 1, 0, 2)
        self._rsa_box_phi, self._rsa_lbl_phi = mk_field("φ(n) = (p−1)(q−1)", 2, 0, 2)
        self._rsa_box_e, self._rsa_lbl_e = mk_field("e   (공개 지수, gcd(e, φ) = 1)", 3, 0, 2)
        self._rsa_box_d, self._rsa_lbl_d = mk_field("d   (개인 지수, e⁻¹ mod φ)", 4, 0, 2)

        # ── Divider ───────────────────────────────────────────────────────────
        tk.Frame(outer, height=1, bg=COLORS["border"]
                 ).grid(row=8, column=0, sticky="ew", pady=(16, 0))

        # ══ SECTION 2 — 암호화 / 복호화 (Encrypt / Decrypt) ════════════════════
        self._sec_label(outer, 9, "2. 암호화 / 복호화  (Encrypt / Decrypt)", pady_top=16)

        ctrl2 = tk.Frame(outer, bg=COLORS["panel_bg"])
        ctrl2.grid(row=10, column=0, sticky="w", pady=(8, 0))

        tk.Label(ctrl2, text="Mode:", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_label).pack(side="left", padx=(0, 8))

        self._rsa_mode = tk.StringVar(value="encrypt")
        tog = tk.Frame(ctrl2, bg=COLORS["surface2"])
        tog.pack(side="left")
        self._rsa_enc_lbl = tk.Label(tog, text="Encrypt", font=self.font_label,
                                     padx=16, pady=6, cursor="hand2")
        self._rsa_dec_lbl = tk.Label(tog, text="Decrypt", font=self.font_label,
                                     padx=16, pady=6, cursor="hand2")
        self._rsa_enc_lbl.pack(side="left")
        self._rsa_dec_lbl.pack(side="left")
        self._rsa_enc_lbl.bind("<Button-1>", lambda e: self._rsa_set_mode("encrypt"))
        self._rsa_dec_lbl.bind("<Button-1>", lambda e: self._rsa_set_mode("decrypt"))
        self._rsa_refresh_toggle()

        tk.Frame(ctrl2, width=16, bg=COLORS["panel_bg"]).pack(side="left")

        self._rsa_load_btn = self._btn(
            ctrl2, "Load Key", self._rsa_load_key,
            bg=COLORS["surface"], fg=COLORS["text"],
            hover_bg=COLORS["surface_hover"])
        self._rsa_load_btn.pack(side="left")

        tk.Frame(ctrl2, width=16, bg=COLORS["panel_bg"]).pack(side="left")
        tk.Label(ctrl2, text="블록 크기:", bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_label).pack(side="left", padx=(0, 8))
        self._rsa_blocksize_var = tk.StringVar(value="")
        # 키 크기와 동일한 Spinbox — 상하 화살표로 1~(키 기준 최대) 증감.
        # 상한(to)은 키 생성/로드 시 _rsa_max_blocksize로 갱신된다.
        self._rsa_bs_spin = tk.Spinbox(
                            ctrl2, textvariable=self._rsa_blocksize_var,
                            from_=1, to=1, increment=1,
                            width=6, bg=COLORS["surface"], fg=COLORS["accent"],
                            buttonbackground=COLORS["surface2"],
                            insertbackground=COLORS["accent"],
                            font=self.font_mono, relief="flat",
                            highlightthickness=1,
                            highlightbackground=COLORS["border"],
                            validate="key", validatecommand=vcmd,
                            command=self._rsa_normalize_blocksize)
        self._rsa_bs_spin.pack(side="left")
        # 편집을 마치면 1~(키 기준 최대) 범위로 보정하고 재실행.
        self._rsa_bs_spin.bind("<FocusOut>", lambda e: self._rsa_normalize_blocksize())
        self._rsa_bs_spin.bind("<Return>", lambda e: self._rsa_normalize_blocksize())

        self._rsa_status = tk.StringVar()
        self._rsa_status_lbl = tk.Label(ctrl2, textvariable=self._rsa_status,
                                        bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                                        font=self.font_label)
        self._rsa_status_lbl.pack(side="left", padx=(12, 0))

        # ── Button row (Mode 바로 아래) ───────────────────────────────────────
        brow = tk.Frame(outer, bg=COLORS["panel_bg"])
        brow.grid(row=11, column=0, sticky="w", pady=(10, 0))

        self._btn(brow, "Clear", self._rsa_clear,
                  bg=COLORS["surface2"], fg="#ffffff",
                  hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left")
        self._btn(brow, "Copy Output",
                  lambda: self._rsa_copy_output(),
                  bg=COLORS["surface"], fg="#ffffff",
                  padx=18, pady=7, hover_bg=COLORS["surface_hover"]
                  ).pack(side="left", padx=(8, 0))
        self._btn(brow, "Load .txt",
                  lambda: self._load_file(self._rsa_in, self._rsa_run),
                  bg=COLORS["surface2"], fg=COLORS["yellow"],
                  padx=18, pady=7, hover_bg=COLORS["surface2_hover"]
                  ).pack(side="left", padx=(8, 0))
        _RSA_EXAMPLE = ("Journalists belong in the gutter because that is where "
                        "the ruling classes throw their guilty secrets. Gerald "
                        "Priestland. The Founding Fathers gave the free press the "
                        "protection it must have to bare the secrets of government "
                        "and inform the people. Hugo Black.")
        self._btn(brow, "example input",
                  lambda: (self._rsa_in.delete("1.0", "end"),
                           self._rsa_in.insert("1.0", _RSA_EXAMPLE),
                           self._rsa_run()),
                  bg=COLORS["accent_dim"], fg=COLORS["subtext"],
                  padx=10, pady=7, hover_bg=COLORS["surface_hover"]
                  ).pack(side="left", padx=(8, 0))

        # ── INPUT / OUTPUT ────────────────────────────────────────────────────
        io_frame = tk.Frame(outer, bg=COLORS["panel_bg"])
        io_frame.grid(row=12, column=0, sticky="nsew", pady=(12, 0))
        io_frame.grid_columnconfigure(0, weight=1)
        io_frame.grid_columnconfigure(1, weight=1)
        io_frame.grid_rowconfigure(1, weight=1)

        inp_hdr = tk.Frame(io_frame, bg=COLORS["panel_bg"])
        inp_hdr.grid(row=0, column=0, sticky="ew", pady=(0, 4))
        tk.Label(inp_hdr, text="INPUT", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w").pack(side="left")
        self._rsa_len_lbl = tk.Label(inp_hdr, text="", bg=COLORS["panel_bg"],
                                     fg=COLORS["accent"], font=self.font_small)
        self._rsa_len_lbl.pack(side="left", padx=(8, 0))
        self._rsa_in_hint = tk.Label(inp_hdr, text="", bg=COLORS["panel_bg"],
                                     fg=COLORS["subtext"], font=self.font_small)
        self._rsa_in_hint.pack(side="left", padx=(8, 0))

        tk.Label(io_frame, text="OUTPUT", bg=COLORS["panel_bg"], fg=COLORS["subtext"],
                 font=self.font_sec, anchor="w"
                 ).grid(row=0, column=1, sticky="w", padx=(12, 0), pady=(0, 4))

        inf, self._rsa_in = self._make_textbox(io_frame, 8)
        inf.grid(row=1, column=0, sticky="nsew")
        self._rsa_in.bind("<KeyRelease>", lambda e: self._rsa_run())

        outf, self._rsa_out = self._make_textbox(io_frame, 8, editable=False,
                                                 fg=COLORS["green"])
        outf.grid(row=1, column=1, sticky="nsew", padx=(12, 0))

        # ── Divider ───────────────────────────────────────────────────────────
        tk.Frame(outer, height=1, bg=COLORS["border"]
                 ).grid(row=13, column=0, sticky="ew", pady=(14, 0))

        # ── Block pipeline display ────────────────────────────────────────────
        self._sec_label(outer, 14, "블록 변환 파이프라인", pady_top=12)
        pipef, self._rsa_pipe = self._make_textbox(outer, 6, editable=False,
                                                   fg=COLORS["accent"])
        pipef.grid(row=15, column=0, sticky="ew", pady=(6, 0))

        # ── Divider ───────────────────────────────────────────────────────────
        tk.Frame(outer, height=1, bg=COLORS["border"]
                 ).grid(row=16, column=0, sticky="ew", pady=(14, 0))

        # ── Block integer chart ───────────────────────────────────────────────
        chart_hdr = tk.Frame(outer, bg=COLORS["panel_bg"])
        chart_hdr.grid(row=17, column=0, sticky="ew", pady=(12, 0))
        tk.Label(chart_hdr, text="블록 정수  (n 대비 비율)", bg=COLORS["panel_bg"],
                 fg=COLORS["subtext"], font=self.font_sec, anchor="w").pack(side="left")
        self._rsa_chart_info = tk.Label(chart_hdr, text="", bg=COLORS["panel_bg"],
                                        fg=COLORS["subtext"], font=self.font_small)
        self._rsa_chart_info.pack(side="left", padx=(8, 0))

        self._rsa_chart = tk.Canvas(outer, height=160, bg=COLORS["panel_bg"],
                                    highlightthickness=0)
        self._rsa_chart.grid(row=18, column=0, sticky="ew", pady=(6, 28))
        self._rsa_chart.bind(
            "<Configure>",
            lambda e: self._rsa_render_chart(
                self._rsa_chart,
                getattr(self._rsa_chart, "_data", None)))

        # State — key values are the single source of truth for encrypt/decrypt.
        self._rsa_p = None
        self._rsa_q = None
        self._rsa_n = None
        self._rsa_phi = None
        self._rsa_e = None
        self._rsa_d = None
        self._rsa_keysize = None
        self._rsa_max_blocksize = None
        self._rsa_gen_running = False
        self._rsa_gen_token = 0
        self._rsa_update_eff()      # Effective SYMBOLS 표시 초기화
        self._rsa_render_keys()

    def _rsa_set_mode(self, mode):
        self._rsa_mode.set(mode)
        self._rsa_refresh_toggle()
        self._rsa_run()

    def _rsa_refresh_toggle(self):
        enc = self._rsa_mode.get() == "encrypt"
        self._rsa_enc_lbl.config(bg=COLORS["accent"]   if enc     else COLORS["surface2"],
                                 fg=COLORS["bg"]       if enc     else COLORS["subtext"])
        self._rsa_dec_lbl.config(bg=COLORS["accent"]   if not enc else COLORS["surface2"],
                                 fg=COLORS["bg"]       if not enc else COLORS["subtext"])

    def _rsa_on_wheel(self, e):
        w = self.winfo_containing(e.x_root, e.y_root)
        while w is not None:
            if isinstance(w, tk.Text):
                return
            w = getattr(w, "master", None)
        self._rsa_scan.yview_scroll(self._wheel_units(e.delta), "units")

    def _rsa_validate_keysize(self, proposed):
        # 정수만 허용 — 빈 문자열(지우는 중) 또는 숫자 4자리 이하만 통과.
        return proposed == "" or (len(proposed) <= 4
                                  and all(c in "0123456789" for c in proposed))

    def _rsa_normalize_keysize(self):
        # 값을 16~2048로 클램프(미만→16, 초과→2048), 빈칸이면 기본 256.
        raw = self._rsa_keysize_var.get().strip()
        try:
            size = int(raw)
        except ValueError:
            size = 256
        size = max(16, min(2048, size))
        self._rsa_keysize_var.set(str(size))
        return size

    def _rsa_get_blocksize(self):
        # 위젯 값을 1~(키 기준 최대) 범위로 클램프해 반환. 키 없으면 최소 1.
        raw = self._rsa_blocksize_var.get().strip()
        try:
            bs = int(raw)
        except ValueError:
            bs = self._rsa_max_blocksize or 1
        if self._rsa_max_blocksize:
            bs = max(1, min(self._rsa_max_blocksize, bs))
        else:
            bs = max(1, bs)
        return bs

    def _rsa_normalize_blocksize(self):
        # 편집 종료 시 블록 크기를 유효 범위로 보정하고 결과를 반영해 재실행.
        bs = self._rsa_get_blocksize()
        self._rsa_blocksize_var.set(str(bs))
        self._rsa_render_keys()
        self._rsa_run()
        return bs

    # ── SYMBOLS (Caesar와 동일한 편집 UI) ──────────────────────────────────
    def _rsa_effective_symbols(self):
        raw = self._rsa_sym.get("1.0", "end-1c")
        s = _dedup(raw)
        if not self._rsa_case_var.get():
            s = _dedup(s.upper())
        return s

    def _rsa_compute_max_blocksize(self):
        # 블록 크기 최대치는 키 크기와 심볼 집합 크기에 함께 의존한다.
        if self._rsa_keysize is None:
            return None
        n_sym = len(self._rsa_effective_symbols())
        if n_sym < 2:
            return None
        return int(math.log(2 ** self._rsa_keysize, n_sym))

    def _rsa_update_eff(self):
        eff = self._rsa_effective_symbols()
        n = len(eff)
        self._rsa_eff_lbl.config(text=eff if eff else "(비어 있음)")
        self._rsa_cnt_lbl.config(text=f"({n}자)")
        # 심볼 집합이 바뀌면 블록 크기 최대치도 갱신되고, 초과 시 클램프.
        self._rsa_max_blocksize = self._rsa_compute_max_blocksize()
        if self._rsa_max_blocksize:
            self._rsa_bs_spin.config(to=self._rsa_max_blocksize)
            cur = self._rsa_blocksize_var.get()
            if cur.isdigit() and int(cur) > self._rsa_max_blocksize:
                self._rsa_blocksize_var.set(str(self._rsa_max_blocksize))

    def _rsa_sym_changed(self):
        raw = self._rsa_sym.get("1.0", "end-1c")
        deduped = _dedup(raw)
        if deduped != raw:
            self._rsa_sym.delete("1.0", "end")
            self._rsa_sym.insert("1.0", deduped)
        self._rsa_update_eff()
        self._rsa_render_keys()
        self._rsa_run()

    def _rsa_add_symbols(self, chars):
        current = self._rsa_sym.get("1.0", "end-1c")
        merged = _dedup(current + chars)
        self._rsa_sym.delete("1.0", "end")
        self._rsa_sym.insert("1.0", merged)
        self._rsa_update_eff()
        self._rsa_render_keys()
        self._rsa_run()

    def _rsa_reset_symbols(self):
        self._rsa_sym.delete("1.0", "end")
        self._rsa_sym.insert("1.0", RSA_SYMBOLS)
        self._rsa_case_var.set(True)
        self._rsa_update_eff()
        self._rsa_render_keys()
        self._rsa_run()

    def _rsa_generate(self):
        if self._rsa_gen_running:
            return
        # 위젯이 정수만 받지만, 포커스 이탈 없이 Generate를 누른 경우에도 안전하게 보정.
        size = self._rsa_normalize_keysize()

        self._rsa_gen_running = True
        self._rsa_gen_token += 1
        token = self._rsa_gen_token
        self._rsa_gen_status.set(f"⏳  {size}비트 키 생성 중…")
        self._rsa_gen_status_lbl.config(fg=COLORS["yellow"])

        q = queue.Queue()

        def worker():
            try:
                result = rsa_generate_keypair(size)
                q.put(("ok", result))
            except Exception as ex:
                q.put(("err", str(ex)))

        threading.Thread(target=worker, daemon=True).start()
        self.after(80, self._rsa_poll_gen, q, token, size)

    def _rsa_poll_gen(self, q, token, size):
        # Guard: panel may have been destroyed or another generation started.
        try:
            if not self._rsa_gen_btn.winfo_exists():
                return
        except Exception:
            return
        if token != self._rsa_gen_token:
            return

        try:
            kind, payload = q.get_nowait()
        except queue.Empty:
            self.after(80, self._rsa_poll_gen, q, token, size)
            return

        self._rsa_gen_running = False
        if kind == "err":
            self._rsa_gen_status.set(f"⚠  키 생성 실패: {payload}")
            self._rsa_gen_status_lbl.config(fg=COLORS["red"])
            return

        k = payload
        self._rsa_p = k["p"]
        self._rsa_q = k["q"]
        self._rsa_n = k["n"]
        self._rsa_phi = k["phi"]
        self._rsa_e = k["e"]
        self._rsa_d = k["d"]
        self._rsa_keysize = size
        self._rsa_max_blocksize = self._rsa_compute_max_blocksize()
        if self._rsa_max_blocksize:
            self._rsa_bs_spin.config(to=self._rsa_max_blocksize)
            self._rsa_blocksize_var.set(str(self._rsa_max_blocksize))
        self._rsa_gen_status.set(f"✓  {size}비트 키 생성 완료  (블록 크기 = {self._rsa_max_blocksize})")
        self._rsa_gen_status_lbl.config(fg=COLORS["green"])
        self._rsa_render_keys()
        self._rsa_run()

    def _rsa_render_keys(self):
        def show(box, lbl, val):
            self._write_output(box, "" if val is None else str(val))
            # 라벨에 자릿수 표기(값 없으면 기본 라벨만).
            lbl.config(text=lbl._base + (f"   —   {len(str(val))}자리"
                                         if val is not None else ""))
        show(self._rsa_box_p, self._rsa_lbl_p, self._rsa_p)
        show(self._rsa_box_q, self._rsa_lbl_q, self._rsa_q)
        show(self._rsa_box_n, self._rsa_lbl_n, self._rsa_n)
        show(self._rsa_box_phi, self._rsa_lbl_phi, self._rsa_phi)
        show(self._rsa_box_e, self._rsa_lbl_e, self._rsa_e)
        show(self._rsa_box_d, self._rsa_lbl_d, self._rsa_d)
        if self._rsa_keysize is None:
            self._rsa_key_summary.config(text="키를 생성하거나 키 파일을 로드하세요",
                                         fg=COLORS["subtext"])
            return
        have = []
        if self._rsa_e is not None:
            have.append("공개키(n,e)")
        if self._rsa_d is not None:
            have.append("개인키(n,d)")
        bs = self._rsa_get_blocksize()
        self._rsa_key_summary.config(
            text=(f"keysize={self._rsa_keysize}   ·   blockSize={bs}"
                  f" (최대 {self._rsa_max_blocksize})"
                  f"   ·   보유: {' , '.join(have) if have else '없음'}"),
            fg=COLORS["text"])

    def _rsa_load_key(self):
        path = filedialog.askopenfilename(
            title="키 파일 선택",
            filetypes=[("Key files", "*.txt"), ("All files", "*.*")])
        if not path:
            return
        try:
            with open(path, "r") as fo:
                content = fo.read().strip()
            parts = content.split(",")
            if len(parts) != 3:
                raise ValueError("형식은 'keySize,n,값' 이어야 합니다")
            keysize = int(parts[0])
            n = int(parts[1])
            x = int(parts[2])
        except Exception as ex:
            self._rsa_status.set(f"⚠  키 파일 로드 실패: {ex}")
            self._rsa_status_lbl.config(fg=COLORS["red"])
            return

        name = os.path.basename(path).lower()
        if "privkey" in name:
            is_public = False
        elif "pubkey" in name:
            is_public = True
        else:
            is_public = messagebox.askyesno(
                "키 종류",
                "이 파일이 공개키입니까?\n\n예 = 공개키 (n, e)\n아니오 = 개인키 (n, d)")

        # 같은 n이면 기존에 불러온 반대쪽 성분(e 또는 d)을 유지 → 공개키·개인키를
        # 차례로 불러와 둘 다 보유할 수 있게 한다. 다른 n이면 이전 키를 초기화.
        if self._rsa_n != n:
            self._rsa_e = None
            self._rsa_d = None
        # A loaded key file has no p·q → those (and φ) are unknown, not displayed.
        self._rsa_p = None
        self._rsa_q = None
        self._rsa_phi = None
        self._rsa_n = n
        self._rsa_keysize = keysize
        self._rsa_keysize_var.set(str(keysize))   # 키 크기 위젯에도 반영
        self._rsa_max_blocksize = self._rsa_compute_max_blocksize()
        if self._rsa_max_blocksize:
            self._rsa_bs_spin.config(to=self._rsa_max_blocksize)
            self._rsa_blocksize_var.set(str(self._rsa_max_blocksize))
        if is_public:
            self._rsa_e = x
            label = "공개키"
        else:
            self._rsa_d = x
            label = "개인키"

        self._rsa_render_keys()
        self._rsa_run()
        self._rsa_status.set(f"✓  {label} 로드됨: {os.path.basename(path)}")
        self._rsa_status_lbl.config(fg=COLORS["green"])

    def _rsa_save_keys(self):
        if (self._rsa_n is None or self._rsa_e is None
                or self._rsa_d is None or self._rsa_keysize is None):
            self._rsa_gen_status.set("⚠  저장하려면 전체 키쌍이 필요합니다 (Generate로 생성)")
            self._rsa_gen_status_lbl.config(fg=COLORS["yellow"])
            return

        app_dir = os.path.dirname(os.path.abspath(__file__))
        pub_path = os.path.join(app_dir, "pubkey.txt")
        priv_path = os.path.join(app_dir, "privkey.txt")

        if os.path.exists(pub_path) or os.path.exists(priv_path):
            if not messagebox.askyesno(
                    "덮어쓰기 확인",
                    "pubkey.txt / privkey.txt 가 이미 존재합니다.\n"
                    "덮어쓸까요?"):
                self._rsa_gen_status.set("저장 취소됨")
                self._rsa_gen_status_lbl.config(fg=COLORS["subtext"])
                return

        try:
            with open(pub_path, "w") as fo:
                fo.write("%s,%s,%s" % (self._rsa_keysize, self._rsa_n, self._rsa_e))
            with open(priv_path, "w") as fo:
                fo.write("%s,%s,%s" % (self._rsa_keysize, self._rsa_n, self._rsa_d))
        except Exception as ex:
            self._rsa_gen_status.set(f"⚠  저장 실패: {ex}")
            self._rsa_gen_status_lbl.config(fg=COLORS["red"])
            return

        self._rsa_gen_status.set("✓  저장됨: pubkey.txt, privkey.txt")
        self._rsa_gen_status_lbl.config(fg=COLORS["green"])

    def _rsa_copy_key(self, which):
        if which == "public":
            if self._rsa_n is None or self._rsa_e is None:
                self._rsa_gen_status.set("⚠  공개키(n, e)가 없습니다")
                self._rsa_gen_status_lbl.config(fg=COLORS["yellow"])
                return
            text = f"{self._rsa_keysize},{self._rsa_n},{self._rsa_e}"
            label = "공개키"
        else:
            if self._rsa_n is None or self._rsa_d is None:
                self._rsa_gen_status.set("⚠  개인키(n, d)가 없습니다")
                self._rsa_gen_status_lbl.config(fg=COLORS["yellow"])
                return
            text = f"{self._rsa_keysize},{self._rsa_n},{self._rsa_d}"
            label = "개인키"
        pyperclip.copy(text)
        self._rsa_gen_status.set(f"{label} 복사됨!")
        self._rsa_gen_status_lbl.config(fg=COLORS["green"])
        self.after(2000, lambda: self._rsa_gen_status.set(""))

    def _rsa_copy_output(self):
        text = self._rsa_out.get("1.0", "end-1c")
        if not text:
            self._rsa_status.set("Nothing to copy.")
            self._rsa_status_lbl.config(fg=COLORS["subtext"])
            return
        pyperclip.copy(text)
        self._rsa_status.set("Copied!")
        self._rsa_status_lbl.config(fg=COLORS["green"])
        self.after(2000, lambda: self._rsa_status.set(""))

    def _rsa_run(self):
        msg = self._rsa_in.get("1.0", "end-1c")
        mode = self._rsa_mode.get()
        # INPUT 메시지 길이를 실시간 표시(모든 조기 반환 이전에 갱신).
        self._rsa_len_lbl.config(text=f"{len(msg)}자" if msg else "")

        if mode == "encrypt":
            self._rsa_in_hint.config(text="(평문)" if msg else "")
            pub = None
            if self._rsa_n is not None and self._rsa_e is not None:
                pub = (self._rsa_n, self._rsa_e)
            if pub is None:
                self._write_output(self._rsa_out, "")
                self._rsa_pipeline_text([])
                self._rsa_render_chart(self._rsa_chart, None)
                if msg:
                    self._rsa_status.set("공개키(n, e)가 없습니다 — 키를 생성하거나 공개키 파일을 로드하세요")
                else:
                    self._rsa_status.set("")
                self._rsa_status_lbl.config(fg=COLORS["subtext"])
                return

            if not msg:
                self._write_output(self._rsa_out, "")
                self._rsa_pipeline_text([])
                self._rsa_render_chart(self._rsa_chart, None)
                self._rsa_status.set("")
                self._rsa_status_lbl.config(fg=COLORS["subtext"])
                return

            # 편집된 심볼 집합(대소문자 옵션 반영)을 기준으로 검증·인코딩.
            eff = self._rsa_effective_symbols()
            if len(eff) < 2:
                self._write_output(self._rsa_out, "")
                self._rsa_pipeline_text([])
                self._rsa_render_chart(self._rsa_chart, None)
                self._rsa_status.set("⚠  심볼 집합에 최소 2자가 필요합니다")
                self._rsa_status_lbl.config(fg=COLORS["red"])
                return
            enc_msg = msg if self._rsa_case_var.get() else msg.upper()
            bad = next((c for c in enc_msg if c not in eff), None)
            if bad is not None:
                self._write_output(self._rsa_out, "")
                self._rsa_pipeline_text([])
                self._rsa_render_chart(self._rsa_chart, None)
                self._rsa_status.set(f"⚠  심볼 집합에 없는 문자: {repr(bad)}")
                self._rsa_status_lbl.config(fg=COLORS["red"])
                return

            try:
                n = self._rsa_n
                bs = self._rsa_get_blocksize()
                rsa_pkc.SYMBOLS = eff   # book 함수가 참조하는 SYMBOLS를 편집본으로 주입
                plain_blocks = rsa_get_blocks(enc_msg, bs)
                enc_blocks = rsa_encrypt_blocks(enc_msg, pub, bs)
                out_str = f"{len(enc_msg)}_{bs}_" + ",".join(map(str, enc_blocks))
                self._write_output(self._rsa_out, out_str)
                self._rsa_status.set(f"✓  {len(enc_blocks)}개 블록 암호화")
                self._rsa_status_lbl.config(fg=COLORS["green"])
                self._rsa_pipeline_text(list(zip(plain_blocks, enc_blocks)),
                                        enc_msg, bs, n, mode="encrypt")
                self._rsa_render_chart(self._rsa_chart,
                                       {"blocks": enc_blocks, "n": n, "mode": "encrypt"})
            except Exception as ex:
                self._write_output(self._rsa_out, "")
                self._rsa_status.set(f"⚠  {ex}")
                self._rsa_status_lbl.config(fg=COLORS["red"])

        else:  # decrypt
            self._rsa_in_hint.config(text="(암호문 형식: 길이_블록크기_c1,c2,…)" if not msg else "")
            priv = None
            if self._rsa_n is not None and self._rsa_d is not None:
                priv = (self._rsa_n, self._rsa_d)
            if priv is None:
                self._write_output(self._rsa_out, "")
                self._rsa_pipeline_text([])
                self._rsa_render_chart(self._rsa_chart, None)
                if msg:
                    self._rsa_status.set("개인키(n, d)가 없습니다 — 키를 생성하거나 개인키 파일을 로드하세요")
                else:
                    self._rsa_status.set("")
                self._rsa_status_lbl.config(fg=COLORS["subtext"])
                return

            if not msg.strip():
                self._write_output(self._rsa_out, "")
                self._rsa_pipeline_text([])
                self._rsa_render_chart(self._rsa_chart, None)
                self._rsa_status.set("")
                self._rsa_status_lbl.config(fg=COLORS["subtext"])
                return

            eff = self._rsa_effective_symbols()
            if len(eff) < 2:
                self._write_output(self._rsa_out, "")
                self._rsa_pipeline_text([])
                self._rsa_render_chart(self._rsa_chart, None)
                self._rsa_status.set("⚠  심볼 집합에 최소 2자가 필요합니다")
                self._rsa_status_lbl.config(fg=COLORS["red"])
                return
            try:
                parts = msg.strip().split("_", 2)
                if len(parts) != 3:
                    raise ValueError("형식 오류: '길이_블록크기_c1,c2,…'")
                msg_len = int(parts[0])
                bs = int(parts[1])
                # 암호문에 담긴 블록 크기를 블록 크기 위젯에 바로 반영.
                if self._rsa_blocksize_var.get() != str(bs):
                    if self._rsa_max_blocksize and bs > self._rsa_max_blocksize:
                        self._rsa_bs_spin.config(to=bs)   # 표시/화살표 상한도 맞춤
                    self._rsa_blocksize_var.set(str(bs))
                enc_blocks = [int(x) for x in parts[2].split(",")]
                n = self._rsa_n
                rsa_pkc.SYMBOLS = eff   # 복호화도 동일 심볼 집합을 사용
                plain = rsa_decrypt_blocks(enc_blocks, msg_len, priv, bs)
                self._write_output(self._rsa_out, plain)
                self._rsa_status.set(f"✓  {len(enc_blocks)}개 블록 복호화")
                self._rsa_status_lbl.config(fg=COLORS["green"])
                plain_blocks = rsa_get_blocks(plain, bs) if plain else []
                self._rsa_pipeline_text(list(zip(plain_blocks, enc_blocks)),
                                        plain, bs, n, mode="decrypt")
                self._rsa_render_chart(self._rsa_chart,
                                       {"blocks": enc_blocks, "n": n, "mode": "decrypt"})
            except Exception as ex:
                self._write_output(self._rsa_out, "")
                self._rsa_status.set(f"⚠  복호화 실패: {ex}")
                self._rsa_status_lbl.config(fg=COLORS["red"])
                self._rsa_pipeline_text([])
                self._rsa_render_chart(self._rsa_chart, None)

    def _rsa_pipeline_text(self, pairs, msg="", bs=1, n=1, mode="encrypt"):
        lines = []
        if not pairs:
            self._write_output(self._rsa_pipe, "")
            return
        MAX_SHOW = 8
        shown = pairs[:MAX_SHOW]
        for i, (pb, cb) in enumerate(shown):
            if mode == "encrypt":
                start = i * bs
                chunk = msg[start:start + bs] if msg else ""
                pb_str = str(pb)
                cb_str = str(cb)
                pb_trunc = pb_str[:18] + "…" if len(pb_str) > 18 else pb_str
                cb_trunc = cb_str[:18] + "…" if len(cb_str) > 18 else cb_str
                lines.append(
                    f"블록 {i+1}:  '{chunk}'  →  평문정수({len(pb_str)}자리)={pb_trunc}"
                    f"  →  암호정수({len(cb_str)}자리)={cb_trunc}")
            else:
                cb_str = str(cb)
                pb_str = str(pb)
                cb_trunc = cb_str[:18] + "…" if len(cb_str) > 18 else cb_str
                pb_trunc = pb_str[:18] + "…" if len(pb_str) > 18 else pb_str
                lines.append(
                    f"블록 {i+1}:  암호정수({len(cb_str)}자리)={cb_trunc}"
                    f"  →  평문정수({len(pb_str)}자리)={pb_trunc}")
        if len(pairs) > MAX_SHOW:
            lines.append(f"… 이하 {len(pairs) - MAX_SHOW}개 블록 생략")
        self._write_output(self._rsa_pipe, "\n".join(lines))

    def _rsa_render_chart(self, cv, data):
        cv._data = data
        cv.delete("all")
        w = cv.winfo_width()
        h = cv.winfo_height()
        if w < 20 or h < 20:
            return
        if not data or not data.get("blocks"):
            cv.create_text(w / 2, h / 2,
                           text="암호화 또는 복호화 후 차트가 표시됩니다",
                           fill=COLORS["subtext"], font=self.font_label)
            return

        blocks = data["blocks"]
        n = data["n"]

        left, right, top, bottom = 44, 16, 16, 28
        plot_w = w - left - right
        plot_h = h - top - bottom
        if plot_w < 24 or plot_h < 20:
            return
        base_y = top + plot_h

        # Each block as % of n (0–100)
        if n == 0:
            return
        pcts = [min(b / n * 100, 100.0) for b in blocks]
        max_pct = max(pcts) if pcts else 0

        # Nice y-axis
        if max_pct <= 0:
            nice_top, tick = 1.0, 0.5
        else:
            raw = max_pct / 5.0
            if raw <= 0:
                raw = 0.01
            mag = 10 ** math.floor(math.log10(raw))
            tick = 10 * mag
            for m in (1, 2, 2.5, 5, 10):
                if m * mag >= raw:
                    tick = m * mag
                    break
            nice_top = math.ceil(max_pct / tick) * tick
            if nice_top <= 0:
                nice_top = tick

        # Gridlines + y-axis labels
        steps = int(round(nice_top / tick))
        for s in range(steps + 1):
            val = tick * s
            y = base_y - (val / nice_top) * plot_h
            cv.create_line(left, y, w - right, y,
                           fill=COLORS["accent_dim"] if s else COLORS["border"])
            cv.create_text(left - 6, y, text=f"{val:g}%", anchor="e",
                           fill=COLORS["subtext"], font=self.font_small)

        # "n 상한" ceiling line at 100%
        n_y = base_y - (100.0 / nice_top) * plot_h
        if n_y >= top:
            cv.create_line(left, n_y, w - right, n_y,
                           fill=COLORS["accent"], dash=(4, 3))
            cv.create_text(left - 6, n_y, text="n", anchor="e",
                           fill=COLORS["accent"], font=self.font_small)

        nb = len(blocks)
        if nb == 0:
            return
        SLOT = max(18, min(48, plot_w // nb))
        bar_w = SLOT * 0.62
        mx_pct = max(pcts)

        for i, (pct, blk) in enumerate(zip(pcts, blocks)):
            cx = left + SLOT * (i + 0.5)
            if cx + SLOT / 2 > w - right:
                break
            bh = (pct / nice_top) * plot_h
            y0 = base_y - bh
            color = COLORS["green"] if pct == mx_pct else COLORS["accent"]
            if bh >= 1:
                cv.create_rectangle(cx - bar_w / 2, y0, cx + bar_w / 2, base_y,
                                    fill=color, outline="")
            cv.create_text(cx, base_y + 10, text=str(i + 1),
                           fill=COLORS["subtext"], font=self.font_small)
            blk_str = str(blk)
            trunc = blk_str[:6] + "…" if len(blk_str) > 6 else blk_str
            cv.create_text(cx, y0 - 7, text=trunc,
                           fill=COLORS["subtext"], font=self.font_small)

        # Baseline
        cv.create_line(left, base_y, w - right, base_y, fill=COLORS["subtext"])

        # Info label
        label_txt = f"{nb}개 블록"
        if nb > plot_w // max(18, SLOT):
            label_txt += "  (일부 생략됨)"
        self._rsa_chart_info.config(text=label_txt)

    def _rsa_clear(self):
        self._rsa_in.delete("1.0", "end")
        self._rsa_len_lbl.config(text="")
        self._rsa_in_hint.config(text="")
        self._write_output(self._rsa_out, "")
        self._write_output(self._rsa_pipe, "")
        self._rsa_render_chart(self._rsa_chart, None)
        self._rsa_chart_info.config(text="")
        self._rsa_status.set("")
        self._rsa_status_lbl.config(fg=COLORS["subtext"])


if __name__ == "__main__":
    app = CipherToolApp()
    app.mainloop()
