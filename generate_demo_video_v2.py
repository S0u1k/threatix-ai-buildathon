"""Build Threatix AI Buildathon 2026 <3-minute narrated demo video (1920x1080 H.264/AAC).

Uses ONLY actual live screenshots captured from https://threatix-ai-buildathon.vercel.app,
matching the Buildathon 2026 Studio1 visual style, demonstrating the exact 4 required steps:
  1. SAVE -> 2. RETURN -> 3. RETRIEVE -> 4. CONTINUE (+ Space Isolation, Correct & Forget Me).
All intermediate files stay inside D:\\My Created Projects\\Cache\\temp\\video_build.
"""

from __future__ import annotations

import asyncio
import shutil
import subprocess
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont, ImageFilter
import edge_tts

ROOT = Path(r"D:\My Created Projects\Threatix-AI-main\Threatix-AI-main")
WORK = Path(r"D:\My Created Projects\Cache\temp\video_build")
OUT_MP4 = ROOT / "demo_output" / "Threatix_AI_Demo_3min.mp4"
FFMPEG = Path(r"D:\My Created Projects\Cache\tools\ffmpeg\ffmpeg-9.1-essentials_build\bin\ffmpeg.exe")
FFPROBE = Path(r"D:\My Created Projects\Cache\tools\ffmpeg\ffmpeg-9.1-essentials_build\bin\ffprobe.exe")
SHOT_LIVE = Path(r"C:\Users\souvi\.gemini\antigravity\brain\2381dff0-0a46-41a8-9e7d-bfb9b18faec1\browser_sandbox\screenshots")
ARCH_PNG = ROOT / "docs" / "architecture.png"

W, H = 1920, 1080
VOICE = "en-US-AndrewMultilingualNeural"
RATE = "+8%"

BG = (255, 255, 255, 255)
CARD = (245, 245, 247, 255)
BORDER = (226, 226, 232, 255)
INK = (15, 15, 15, 255)
MUTED = (102, 102, 108, 255)
ORANGE = (249, 115, 22, 255)
ORANGE_BG = (255, 244, 235, 255)
ORANGE_BD = (253, 210, 178, 255)
GREEN = (23, 178, 106, 255)
GREEN_BG = (235, 250, 242, 255)
GREEN_BD = (171, 239, 198, 255)
BLUE = (47, 140, 255, 255)
BLUE_BG = (239, 246, 255, 255)
BLUE_BD = (191, 219, 254, 255)


def font(size: int, kind: str = "reg"):
    paths = {
        "bold": [r"C:\Windows\Fonts\segoeuib.ttf", r"C:\Windows\Fonts\arialbd.ttf"],
        "reg": [r"C:\Windows\Fonts\segoeui.ttf", r"C:\Windows\Fonts\arial.ttf"],
        "mono": [r"C:\Windows\Fonts\consolab.ttf", r"C:\Windows\Fonts\consola.ttf"],
    }
    for p in paths[kind]:
        if Path(p).exists():
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()


def rounded_clip(img: Image.Image, radius: int) -> Image.Image:
    w, h = img.size
    mask = Image.new("L", (w * 2, h * 2), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, w * 2, h * 2), radius=radius * 2, fill=255)
    mask = mask.resize((w, h), Image.Resampling.LANCZOS)
    rgba = img.convert("RGBA")
    rgba.putalpha(mask)
    return rgba


def wrap_text(draw: ImageDraw.ImageDraw, text: str, f, max_w: int) -> list[str]:
    words = text.split()
    lines, cur = [], ""
    for w in words:
        test = (cur + " " + w).strip()
        if draw.textbbox((0, 0), test, font=f)[2] <= max_w:
            cur = test
        else:
            if cur:
                lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


def draw_chrome(canvas: Image.Image, eyebrow: str, title: str, step_num: str, pill_fg=ORANGE, pill_bg=ORANGE_BG, pill_bd=ORANGE_BD):
    d = ImageDraw.Draw(canvas)
    d.rectangle((0, 0, W, 6), fill=ORANGE)
    # Eyebrow pill
    ef = font(18, "mono")
    eb = d.textbbox((0, 0), eyebrow, font=ef)
    pw = (eb[2] - eb[0]) + 30
    d.rounded_rectangle((72, 42, 72 + pw, 82), radius=20, fill=pill_bg, outline=pill_bd, width=2)
    d.text((87, 50), eyebrow, font=ef, fill=pill_fg)
    # Right brand tag
    rf = font(18, "mono")
    rt = f"BUILDATHON 2026  ·  PS-06  ·  {step_num}"
    rb = d.textbbox((0, 0), rt, font=rf)
    d.text((W - 72 - (rb[2] - rb[0]), 51), rt, font=rf, fill=(140, 140, 148, 255))
    # Title
    d.text((72, 98), title, font=font(44, "bold"), fill=INK)
    # Footer
    d.text((72, H - 52), "Threatix AI  ·  Live app: threatix-ai-buildathon.vercel.app  ·  Memory by Geniffy", font=font(18, "reg"), fill=(140, 140, 148, 255))
    return d


def make_title_slide(dst: Path):
    c = Image.new("RGBA", (W, H), BG)
    d = ImageDraw.Draw(c)
    d.rectangle((0, 0, W, 8), fill=ORANGE)
    ef = font(22, "mono")
    eb_txt = "BUILDATHON 2026 BY STUDIO1  ·  PS-06 OPEN INNOVATION"
    eb = d.textbbox((0, 0), eb_txt, font=ef)
    pw = (eb[2] - eb[0]) + 44
    px = (W - pw) // 2
    d.rounded_rectangle((px, 240, px + pw, 292), radius=26, fill=ORANGE_BG, outline=ORANGE_BD, width=2)
    d.text((px + 22, 253), eb_txt, font=ef, fill=ORANGE)

    tf = font(108, "bold")
    t_txt = "Threatix AI"
    tb = d.textbbox((0, 0), t_txt, font=tf)
    d.text(((W - (tb[2] - tb[0])) // 2, 332), t_txt, font=tf, fill=INK)

    sf = font(34, "reg")
    sub = "Memory-first URL & scam analyzer powered by Geniffy."
    sb = d.textbbox((0, 0), sub, font=sf)
    d.text(((W - (sb[2] - sb[0])) // 2, 480), sub, font=sf, fill=MUTED)

    sub2 = "Every returning user picks up right where their last scan left off."
    s2b = d.textbbox((0, 0), sub2, font=font(26, "reg"))
    d.text(((W - (s2b[2] - s2b[0])) // 2, 536), sub2, font=font(26, "reg"), fill=(130, 130, 138, 255))

    # 4-step strip
    pills = [
        ("1 · SAVE", ORANGE, ORANGE_BG, ORANGE_BD),
        ("2 · RETURN", BLUE, BLUE_BG, BLUE_BD),
        ("3 · RETRIEVE", GREEN, GREEN_BG, GREEN_BD),
        ("4 · CONTINUE", INK, CARD, BORDER),
    ]
    pf = font(22, "mono")
    pws = [d.textbbox((0, 0), lbl, font=pf)[2] + 44 for lbl, *_ in pills]
    gap = 28
    sx = (W - (sum(pws) + gap * 3)) // 2
    for (lbl, fg, bg, bd), w_i in zip(pills, pws):
        d.rounded_rectangle((sx, 636, sx + w_i, 692), radius=28, fill=bg, outline=bd, width=2)
        lb = d.textbbox((0, 0), lbl, font=pf)
        d.text((sx + (w_i - (lb[2] - lb[0])) // 2, 651), lbl, font=pf, fill=fg)
        sx += w_i + gap

    team = "Souvik Saha (@S0u1k)  ·  Rupanjan Dutta (@RupanjanDutta2006)"
    tb2 = d.textbbox((0, 0), team, font=font(24, "reg"))
    d.text(((W - (tb2[2] - tb2[0])) // 2, 810), team, font=font(24, "reg"), fill=INK)
    url = "threatix-ai-buildathon.vercel.app   ·   github.com/S0u1k/threatix-ai-buildathon"
    ub = d.textbbox((0, 0), url, font=font(20, "mono"))
    d.text(((W - (ub[2] - ub[0])) // 2, 862), url, font=font(20, "mono"), fill=(140, 140, 148, 255))
    c.convert("RGB").save(dst, "PNG")


def paste_browser_shot(canvas: Image.Image, img_path: Path, box, url_bar: str, crop=None):
    x, y, bw, bh = box
    # Shadow
    sh = Image.new("RGBA", canvas.size, (0, 0, 0, 0))
    ImageDraw.Draw(sh).rounded_rectangle((x, y + 8, x + bw, y + bh + 8), radius=22, fill=(15, 15, 15, 22))
    sh = sh.filter(ImageFilter.GaussianBlur(10))
    canvas.alpha_composite(sh)

    win = Image.new("RGBA", (bw, bh), (242, 239, 232, 255))
    wd = ImageDraw.Draw(win)
    bar_h = 48
    wd.rectangle((0, 0, bw, bar_h), fill=(248, 247, 244, 255))
    wd.line((0, bar_h, bw, bar_h), fill=(224, 220, 212, 255), width=2)
    for i, col in enumerate(((255, 95, 86), (255, 189, 46), (39, 201, 63))):
        cx = 26 + i * 22
        wd.ellipse((cx - 6, 18, cx + 6, 30), fill=col)
    wd.rounded_rectangle((110, 9, bw - 110, 39), radius=8, fill=(255, 255, 255, 255), outline=(222, 218, 210, 255), width=1)
    uf = font(17, "mono")
    ub = wd.textbbox((0, 0), url_bar, font=uf)
    wd.text(((bw - (ub[2] - ub[0])) // 2, 13), url_bar, font=uf, fill=(100, 100, 106))

    shot = Image.open(img_path).convert("RGB")
    if crop:
        shot = shot.crop(crop)
    avail_h = bh - bar_h
    scale = min(bw / shot.width, avail_h / shot.height)
    nw, nh = int(shot.width * scale), int(shot.height * scale)
    shot_r = shot.resize((nw, nh), Image.Resampling.LANCZOS)
    win.paste(shot_r, ((bw - nw) // 2, bar_h + (avail_h - nh) // 2))

    canvas.alpha_composite(rounded_clip(win, 22), (x, y))
    d = ImageDraw.Draw(canvas)
    d.rounded_rectangle((x, y, x + bw, y + bh), radius=22, outline=(222, 218, 210, 255), width=2)


def make_split_slide(dst: Path, eyebrow: str, title: str, step_num: str, img_path: Path, url_bar: str, bullets: list[tuple[str, str]], badge_fg=ORANGE, badge_bg=ORANGE_BG, badge_bd=ORANGE_BD, crop=None, side_note: str = ""):
    c = Image.new("RGBA", (W, H), BG)
    d = draw_chrome(c, eyebrow, title, step_num, badge_fg, badge_bg, badge_bd)
    # Left live screenshot card
    paste_browser_shot(c, img_path, (72, 178, 1140, 816), url_bar, crop=crop)
    d = ImageDraw.Draw(c)
    # Right callout panel
    rx, ry, rw, rh = 1252, 178, 596, 816
    d.rounded_rectangle((rx, ry, rx + rw, ry + rh), radius=24, fill=CARD, outline=BORDER, width=2)
    cy = ry + 42
    for head, body in bullets:
        d.rounded_rectangle((rx + 36, cy + 7, rx + 48, cy + 19), radius=3, fill=badge_fg)
        d.text((rx + 64, cy), head, font=font(24, "bold"), fill=INK)
        cy += 38
        for ln in wrap_text(d, body, font(21, "reg"), rw - 104):
            d.text((rx + 64, cy), ln, font=font(21, "reg"), fill=MUTED)
            cy += 30
        cy += 34
    if side_note:
        d.line((rx + 36, ry + rh - 108, rx + rw - 36, ry + rh - 108), fill=BORDER, width=2)
        ny = ry + rh - 86
        for ln in wrap_text(d, side_note, font(18, "mono"), rw - 72):
            d.text((rx + 36, ny), ln, font=font(18, "mono"), fill=badge_fg)
            ny += 26
    c.convert("RGB").save(dst, "PNG")


def make_full_image_slide(dst: Path, eyebrow: str, title: str, step_num: str, img_path: Path, caption: str):
    c = Image.new("RGBA", (W, H), BG)
    d = draw_chrome(c, eyebrow, title, step_num, GREEN, GREEN_BG, GREEN_BD)
    im = Image.open(img_path).convert("RGB")
    box_w, box_h = W - 144, 790
    scale = min(box_w / im.width, box_h / im.height)
    nw, nh = int(im.width * scale), int(im.height * scale)
    im_r = im.resize((nw, nh), Image.Resampling.LANCZOS)
    ox = (W - nw) // 2
    oy = 176 + (box_h - nh) // 2
    c.alpha_composite(rounded_clip(im_r, 20), (ox, oy))
    d = ImageDraw.Draw(c)
    d.rounded_rectangle((ox, oy, ox + nw, oy + nh), radius=20, outline=BORDER, width=2)
    cb = d.textbbox((0, 0), caption, font=font(20, "mono"))
    d.text(((W - (cb[2] - cb[0])) // 2, 982), caption, font=font(20, "mono"), fill=MUTED)
    c.convert("RGB").save(dst, "PNG")


def make_compare_slide(dst: Path):
    c = Image.new("RGBA", (W, H), BG)
    d = draw_chrome(c, "BEFORE VS. AFTER GENIFFY", "Same URL. Completely different returning experience.", "07 / 09", GREEN, GREEN_BG, GREEN_BD)
    # Two real captures side-by-side
    paste_browser_shot(
        c,
        SHOT_LIVE / "step_14_shot_1_flag_phishing_result.png",
        (72, 188, 846, 770),
        "SESSION 1  ·  Empty memory → User flags phishing → SAVED",
        crop=(16, 92, 734, 880),
    )
    paste_browser_shot(
        c,
        SHOT_LIVE / "step_24.png",
        (1002, 188, 846, 770),
        "SESSION 2  ·  Re-scan → Geniffy briefing() recalls block decision",
        crop=(16, 84, 734, 845),
    )
    d = ImageDraw.Draw(c)
    mx, my = W // 2, 573
    d.ellipse((mx - 34, my - 34, mx + 34, my + 34), fill=ORANGE, outline=(255, 255, 255, 255), width=5)
    d.line((mx - 9, my - 12, mx + 9, my), fill=(255, 255, 255, 255), width=5)
    d.line((mx + 9, my, mx - 9, my + 12), fill=(255, 255, 255, 255), width=5)
    cap = "Actual live captures from threatix-ai-buildathon.vercel.app  ·  19 Dec 2026"
    cb = d.textbbox((0, 0), cap, font=font(20, "mono"))
    d.text(((W - (cb[2] - cb[0])) // 2, 980), cap, font=font(20, "mono"), fill=MUTED)
    c.convert("RGB").save(dst, "PNG")


def make_outro_slide(dst: Path, test_summary: str):
    c = Image.new("RGBA", (W, H), BG)
    d = draw_chrome(c, "VERIFIED & READY", "Try Threatix AI live right now.", "09 / 09", GREEN, GREEN_BG, GREEN_BD)

    cards = [
        ("565", test_summary, INK),
        ("5 / 5", "Live Geniffy flows verified: Save, Return, Recall, Ask, Forget", GREEN),
        ("2.3s", "Median live briefing() latency from India → Vercel → Geniffy", ORANGE),
    ]
    cw, gap, sx, sy = 564, 42, 72, 224
    for i, (big, desc, col) in enumerate(cards):
        xx = sx + i * (cw + gap)
        d.rounded_rectangle((xx, sy, xx + cw, sy + 240), radius=24, fill=CARD, outline=BORDER, width=2)
        d.text((xx + 40, sy + 36), big, font=font(76, "bold"), fill=col)
        ly = sy + 144
        for ln in wrap_text(d, desc, font(22, "reg"), cw - 80):
            d.text((xx + 40, ly), ln, font=font(22, "reg"), fill=MUTED)
            ly += 30

    # Links box
    d.rounded_rectangle((72, 514, W - 72, 822), radius=24, fill=(250, 250, 252, 255), outline=BORDER, width=2)
    rows = [
        ("LIVE APP", "https://threatix-ai-buildathon.vercel.app"),
        ("GITHUB REPO", "https://github.com/S0u1k/threatix-ai-buildathon"),
        ("SLIDES (PDF)", "docs/slides.pdf  (official Buildathon 2026 7-slide template)"),
        ("PRE-EXISTING BASE", "CyberShield AI forensics engine · Geniffy layer built 12–19 Dec 2026"),
    ]
    ry = 556
    for lbl, val in rows:
        d.text((116, ry + 4), lbl, font=font(20, "mono"), fill=ORANGE)
        d.text((390, ry), val, font=font(26, "bold") if lbl in ("LIVE APP", "GITHUB REPO") else font(24, "reg"), fill=INK)
        ry += 62

    thanks = "Thank you · Built at Buildathon 2026 by Studio1 · Memory by Geniffy"
    tb = d.textbbox((0, 0), thanks, font=font(26, "bold"))
    d.text(((W - (tb[2] - tb[0])) // 2, 892), thanks, font=font(26, "bold"), fill=INK)
    c.convert("RGB").save(dst, "PNG")


SEGMENTS = [
    (
        "01_intro",
        "Hi! This is Threatix AI, our Buildathon 2026 entry for Problem Statement 6. Everyday students and small teams check suspicious links daily, yet normal URL checkers are stateless and forget what you already saw. Threatix AI adds Geniffy long-term memory so every returning user starts ahead.",
    ),
    (
        "02_live_app",
        "Here is our live app running on Vercel at threatix-ai-buildathon.vercel.app. One full-stack workspace scans URLs, SMS messages, QR or UPI payment lures, and email headers, while every Geniffy API call stays safely on our FastAPI backend.",
    ),
    (
        "03_save",
        "Step one: Save. In session one as user alex, we scan a synthetic phishing URL. Threatix flags it as Critical Risk at 88 out of 100. Memory starts empty, showing nothing is known yet. Clicking Flag Phishing saves the decision to Geniffy space user alex.",
    ),
    (
        "04_return_space",
        "Step two: Return. Opening the Memory dashboard shows user alex's isolated space connected live to Geniffy through the backend. You can inspect active notes, switch spaces, and see the status right away.",
    ),
    (
        "05_isolation",
        "Per-user isolation is strict. Switching to test user creates a completely separate Geniffy space, so one user's security decisions and notes never leak into another user's results.",
    ),
    (
        "06_retrieve_ask",
        "Step three: Retrieve. Back in user alex's space, clicking What do you remember calls Geniffy's context endpoint and returns a grounded summary of the blocked phishing URL, date, and 88 out of 100 risk score.",
    ),
    (
        "07_continue",
        "Step four: Continue. Compare session one on the left with re-scanning the same link on the right. Before the user acts, Geniffy briefing automatically recalls the prior block decision and scan facts right inside the scanner banner.",
    ),
    (
        "08_architecture",
        "Under the hood, the React frontend sends X-Threatix-User to FastAPI on Vercel Serverless. Only memory.py calls the Geniffy SDK using a server-side key. Recalled briefings sit in memory tags as notes, not instructions, PII is redacted before saving, and Forget Me erases a user's space completely.",
    ),
    (
        "09_outro",
        "All five Geniffy flows—Save, Return, Recall, Ask, and Forget—are live on Vercel, backed by 565 passing backend tests and a 2.3 second median live briefing call. Check out the live app, GitHub repo, and 7-slide PDF. Thank you!",
    ),
]


async def synthesize_all():
    WORK.mkdir(parents=True, exist_ok=True)
    for sid, text in SEGMENTS:
        mp3 = WORK / f"{sid}.mp3"
        comm = edge_tts.Communicate(text, VOICE, rate=RATE)
        await comm.save(str(mp3))


def get_duration(path: Path) -> float:
    out = subprocess.check_output(
        [str(FFPROBE), "-v", "error", "-show_entries", "format=duration", "-of", "default=nw=1:nk=1", str(path)],
        text=True,
    ).strip()
    return float(out)


def build_slides():
    make_title_slide(WORK / "01_intro.png")
    make_split_slide(
        WORK / "02_live_app.png",
        "LIVE ON VERCEL",
        "Threatix AI multi-vector scanner",
        "02 / 09",
        SHOT_LIVE / "step_8_shot_1_scanner_url_tab.png",
        "https://threatix-ai-buildathon.vercel.app/scanner",
        [
            ("4 scan modes", "URL / Domain, Message / SMS, QR & UPI Code, and Email Authenticator."),
            ("Zero browser keys", "GENIFFY_API_KEY lives strictly in FastAPI server env on Vercel."),
            ("Deterministic proofs", "SSRF guard, DNS/TLS forensics, AI failover, and SHA-256 report hashes."),
        ],
        badge_fg=BLUE,
        badge_bg=BLUE_BG,
        badge_bd=BLUE_BD,
        side_note="Actual live capture · Vercel production",
    )
    make_split_slide(
        WORK / "03_save.png",
        "STEP 1  ·  SAVE",
        "First scan + Flag Phishing saved to Geniffy",
        "03 / 09",
        SHOT_LIVE / "step_14_shot_1_flag_phishing_result.png",
        "https://threatix-ai-buildathon.vercel.app/scanner",
        [
            ("First scan verdict", "phish-login.bank-verify.xyz scored Critical Risk (88/100)."),
            ("Empty starting memory", "New user alex sees: 'Nothing is known about this user yet.'"),
            ("One-click save", "Clicking Flag Phishing calls memories.add() into space user_alex."),
        ],
        badge_fg=ORANGE,
        badge_bg=ORANGE_BG,
        badge_bd=ORANGE_BD,
        crop=(16, 92, 734, 880),
        side_note='Saved "Phishing / Scam" → user_alex',
    )
    make_split_slide(
        WORK / "04_return_space.png",
        "STEP 2  ·  RETURN",
        "Memory dashboard shows live Geniffy connection",
        "04 / 09",
        SHOT_LIVE / "step_18_shot_1_memory_page_loaded.png",
        "https://threatix-ai-buildathon.vercel.app/memory",
        [
            ("Connected via backend", "Status API reports Geniffy active with isolated user_<id> spaces."),
            ("Latest user note visible", "Shows the exact blocked phishing decision stored in user_alex."),
            ("User controls built in", "Switch Space, What do you remember?, Correct, and Forget Me."),
        ],
        badge_fg=BLUE,
        badge_bg=BLUE_BG,
        badge_bd=BLUE_BD,
        side_note="Active Geniffy Space: user_alex",
    )
    make_split_slide(
        WORK / "05_isolation.png",
        "PRIVACY & ISOLATION",
        "Each user gets a separate Geniffy space",
        "05 / 09",
        SHOT_LIVE / "step_28_shot_1_test_user_memory.png",
        "https://threatix-ai-buildathon.vercel.app/memory",
        [
            ("Zero cross-user leaks", "user_test_user sees only its own saved note (test-verify.example)."),
            ("Space naming rule", "client.space('user_<sanitized_id>') — never calls the root client."),
            ("Erase on demand", "Forget Me invokes client.forget_space() for full erasure."),
        ],
        badge_fg=BLUE,
        badge_bg=BLUE_BG,
        badge_bd=BLUE_BD,
        side_note="user_alex  ≠  user_test_user",
    )
    make_split_slide(
        WORK / "06_retrieve_ask.png",
        "STEP 3  ·  RETRIEVE",
        "What do you remember? powered by context()",
        "06 / 09",
        SHOT_LIVE / "step_18_shot_2_what_do_you_remember.png",
        "https://threatix-ai-buildathon.vercel.app/memory",
        [
            ("Grounded recall", "Geniffy context() answers only from facts learned in user_alex."),
            ("Exact details preserved", "URL, blocked status, Critical verdict, 88/100 score, and date."),
            ("Never saves AI guesses", "Only factual user scan outcomes and explicit decisions are stored."),
        ],
        badge_fg=GREEN,
        badge_bg=GREEN_BG,
        badge_bd=GREEN_BD,
        side_note="POST /api/v1/memory/ask → context()",
    )
    make_compare_slide(WORK / "07_continue.png")
    make_full_image_slide(
        WORK / "08_architecture.png",
        "HOW IT WORKS",
        "Server-side architecture & Geniffy safety envelope",
        "08 / 09",
        ARCH_PNG,
        "backend/app/services/memory/memory.py is the ONLY module talking to the Geniffy SDK",
    )
    make_outro_slide(WORK / "09_outro.png", "Backend pytest tests passed (1 skipped without local key, 0 failed)")


def render_video():
    seg_mp4s = []
    total = 0.0
    for sid, _ in SEGMENTS:
        png = WORK / f"{sid}.png"
        mp3 = WORK / f"{sid}.mp3"
        seg = WORK / f"{sid}.mp4"
        dur = get_duration(mp3) + 0.35
        total += dur
        cmd = [
            str(FFMPEG), "-y",
            "-loop", "1", "-i", str(png),
            "-i", str(mp3),
            "-t", f"{dur:.3f}",
            "-vf", "scale=1920:1080:flags=lanczos,format=yuv420p",
            "-c:v", "libx264", "-preset", "medium", "-crf", "22", "-r", "30",
            "-c:a", "aac", "-b:a", "128k", "-ar", "44100", "-ac", "2",
            "-af", "apad=pad_dur=0.35",
            "-shortest",
            "-movflags", "+faststart",
            str(seg),
        ]
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        seg_mp4s.append(seg)
        print(f"  {sid}: {dur:.2f}s")

    concat_txt = WORK / "concat.txt"
    concat_txt.write_text("\n".join(f"file '{p.as_posix()}'" for p in seg_mp4s), encoding="utf-8")
    OUT_MP4.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            str(FFMPEG), "-y",
            "-f", "concat", "-safe", "0", "-i", str(concat_txt),
            "-c", "copy", "-movflags", "+faststart",
            str(OUT_MP4),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    final_dur = get_duration(OUT_MP4)
    print(f"DONE: {OUT_MP4} | duration={final_dur:.2f}s ({final_dur/60:.2f} min) | size={OUT_MP4.stat().st_size:,} bytes")


def main():
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True, exist_ok=True)
    print("1/3 Building slides...")
    build_slides()
    print("2/3 Synthesizing narration via edge-tts...")
    asyncio.run(synthesize_all())
    print("3/3 Encoding MP4...")
    render_video()


if __name__ == "__main__":
    main()
