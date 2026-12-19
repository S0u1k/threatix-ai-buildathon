#!/usr/bin/env python3
"""
Threatix AI - 3 Minute Demo Video Generator
Creates a narrated demo video showing Save → Return → Retrieve → Continue flow
"""

import os
import sys
import subprocess
import tempfile
import asyncio
from pathlib import Path

# Add FFmpeg to PATH
ffmpeg_bin = r"D:\My Created Projects\Cache\tools\ffmpeg\ffmpeg-9.1-essentials_build\bin"
os.environ["PATH"] = ffmpeg_bin + os.pathsep + os.environ["PATH"]

# Try to import PIL
try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError:
    print("Installing Pillow...")
    subprocess.run([sys.executable, "-m", "pip", "install", "Pillow"], check=True)
    from PIL import Image, ImageDraw, ImageFont

# Try to import TTS
try:
    import edge_tts
except ImportError:
    print("Installing edge-tts...")
    subprocess.run([sys.executable, "-m", "pip", "install", "edge-tts"], check=True)
    import edge_tts

OUTPUT_DIR = Path(r"D:\My Created Projects\Threatix-AI-main\Threatix-AI-main\demo_output")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

SCREENSHOTS_DIR = Path(r"C:\Users\souvi\.gemini\antigravity\brain\d3e3fbb9-46b6-4ca2-8a0c-419d8f78643a\browser_evidence")

# Video settings
WIDTH, HEIGHT = 1920, 1080
FPS = 30
DURATION_SECONDS = 180  # 3 minutes

# Colors
BG_DARK = (20, 20, 26)
BG_CARD = (30, 30, 38)
ACCENT_ORANGE = (255, 85, 0)
ACCENT_GREEN = (23, 178, 106)
TEXT_WHITE = (255, 255, 255)
TEXT_GRAY = (180, 180, 180)
TEXT_DARK = (20, 20, 26)

def create_slide_bg(title, subtitle="", width=WIDTH, height=HEIGHT):
    """Create a branded slide background"""
    img = Image.new('RGB', (width, height), BG_DARK)
    draw = ImageDraw.Draw(img)
    
    # Accent line at top
    draw.rectangle([0, 0, width, 6], fill=ACCENT_ORANGE)
    
    # Try to load fonts
    try:
        font_title = ImageFont.truetype("arial.ttf", 72)
        font_subtitle = ImageFont.truetype("arial.ttf", 36)
        font_body = ImageFont.truetype("arial.ttf", 28)
    except:
        font_title = ImageFont.load_default()
        font_subtitle = ImageFont.load_default()
        font_body = ImageFont.load_default()
    
    # Title
    title_bbox = draw.textbbox((0, 0), title, font=font_title)
    title_w = title_bbox[2] - title_bbox[0]
    draw.text(((width - title_w) // 2, 200), title, font=font_title, fill=TEXT_WHITE)
    
    # Subtitle
    if subtitle:
        sub_bbox = draw.textbbox((0, 0), subtitle, font=font_subtitle)
        sub_w = sub_bbox[2] - sub_bbox[0]
        draw.text(((width - sub_w) // 2, 300), subtitle, font=font_subtitle, fill=TEXT_GRAY)
    
    # Footer
    footer = "Threatix AI  •  Buildathon 2026  •  PS-06 Open Innovation  •  Powered by Geniffy"
    footer_bbox = draw.textbbox((0, 0), footer, font=font_body)
    footer_w = footer_bbox[2] - footer_bbox[0]
    draw.text(((width - footer_w) // 2, height - 100), footer, font=font_body, fill=ACCENT_ORANGE)
    
    return img

def create_feature_card(draw, x, y, w, h, title, desc, icon_color=ACCENT_ORANGE):
    """Draw a feature card"""
    # Card background
    draw.rounded_rectangle([x, y, x + w, y + h], radius=16, fill=BG_CARD, outline=(60, 60, 70), width=2)
    
    # Accent dot
    draw.ellipse([x + 24, y + 24, x + 40, y + 40], fill=icon_color)
    
    # Title
    try:
        font_t = ImageFont.truetype("arial.ttf", 28)
        font_d = ImageFont.truetype("arial.ttf", 20)
    except:
        font_t = ImageFont.load_default()
        font_d = ImageFont.load_default()
    
    draw.text((x + 56, y + 24), title, font=font_t, fill=TEXT_WHITE)
    draw.text((x + 24, y + 70), desc, font=font_d, fill=TEXT_GRAY)

async def generate_tts(text, output_path):
    """Generate TTS audio using edge-tts"""
    communicate = edge_tts.Communicate(text, "en-US-GuyNeural", rate="+5%", volume="+10%")
    await communicate.save(output_path)

def run_generate_tts(text, output_path):
    """Sync wrapper for async TTS"""
    asyncio.run(generate_tts(text, output_path))

def create_intro_slide():
    img = create_slide_bg("Threatix AI", "Memory-First Cybersecurity URL & Scam Analyzer")
    # Add problem statement
    try:
        font = ImageFont.truetype("arial.ttf", 32)
    except:
        font = ImageFont.load_default()
    
    draw = ImageDraw.Draw(img)
    problem_lines = [
        "Problem: Standard URL checkers are completely stateless",
        "Every scan starts from zero — forgetting flagged domains,",
        "whitelisted false positives, and recurring phishing campaigns"
    ]
    y = 450
    for line in problem_lines:
        bbox = draw.textbbox((0, 0), line, font=font)
        w = bbox[2] - bbox[0]
        draw.text(((WIDTH - w) // 2, y), line, font=font, fill=TEXT_GRAY)
        y += 50
    
    img.save(OUTPUT_DIR / "slide_01_intro.png")

def create_architecture_slide():
    img = create_slide_bg("Architecture", "Four Pillars — Unified Defense Pipeline")
    draw = ImageDraw.Draw(img)
    
    features = [
        ("🛡️  Stateless Scanner", "URLs, Messages, QR/UPI, Emails\nwith SSRF protection & forensics"),
        ("🧠  Geniffy Memory", "Per-user isolated spaces\nSave → Return → Retrieve → Continue"),
        ("🤖  Multi-Provider AI", "Groq → Gemini → OpenAI failover\nEvidenceValidator anti-hallucination"),
        ("👤  User Control", "Mark Safe / Flag Phishing\nCorrect memories • Forget Me"),
    ]
    
    for i, (title, desc) in enumerate(features):
        col = i % 2
        row = i // 2
        x = 120 + col * 900
        y = 420 + row * 280
        create_feature_card(draw, x, y, 820, 220, title, desc)
    
    img.save(OUTPUT_DIR / "slide_02_architecture.png")

def create_geniffy_flow_slide():
    img = create_slide_bg("Geniffy Memory Flow", "Core Innovation: Persistent Per-User Threat History")
    draw = ImageDraw.Draw(img)
    
    steps = [
        ("SAVE", "memories.add()\nPersist scan outcomes\n& Trust/Phishing decisions", ACCENT_GREEN),
        ("RETURN", "X-Threatix-User header\nMaps to user_<id> space\nNew session = same memory", ACCENT_ORANGE),
        ("RETRIEVE", "briefing(cue=...) before AI\ncontext() for 'What do you\nremember?' search()", (100, 200, 255)),
        ("CONTINUE", "Recalled banner surfaces\nthreat context before\nuser acts", (255, 150, 50)),
    ]
    
    try:
        font_step = ImageFont.truetype("arial.ttf", 26)
        font_desc = ImageFont.truetype("arial.ttf", 18)
    except:
        font_step = ImageFont.load_default()
        font_desc = ImageFont.load_default()
    
    # Draw flow arrows
    for i, (title, desc, color) in enumerate(steps):
        x = 100 + i * 450
        y = 400
        # Step circle
        draw.ellipse([x + 120, y, x + 200, y + 80], fill=color, outline=TEXT_WHITE, width=3)
        draw.text((x + 135, y + 18), str(i+1), font=font_step, fill=TEXT_WHITE)
        # Title
        bbox = draw.textbbox((0, 0), title, font=font_step)
        w = bbox[2] - bbox[0]
        draw.text((x + 160 - w//2, y + 100), title, font=font_step, fill=TEXT_WHITE)
        # Description
        for j, line in enumerate(desc.split('\n')):
            draw.text((x + 50, y + 140 + j * 28), line, font=font_desc, fill=TEXT_GRAY)
        # Arrow
        if i < 3:
            ax = x + 410
            draw.polygon([(ax, y + 35), (ax + 30, y + 20), (ax + 30, y + 50)], fill=ACCENT_ORANGE)
    
    img.save(OUTPUT_DIR / "slide_03_geniffy_flow.png")

def create_demo_slide():
    img = create_slide_bg("Live Demo Walkthrough", "Save → Return → Retrieve → Continue")
    draw = ImageDraw.Draw(img)
    
    scenes = [
        ("1. Scan a suspicious URL", "https://phish-login.bank-verify.xyz\n→ Technical forensics + AI analysis"),
        ("2. Geniffy Memory Recall banner", "Shows prior threat context\nfrom previous sessions"),
        ("3. User marks 'Flag Phishing'", "Decision saved to Geniffy\nvia memories.add()"),
        ("4. Return in new session", "Same URL scanned again\nMemory Recall shows prior flag"),
        ("5. 'What do you remember?'", "context() answers with full\nhistory of flagged domains"),
        ("6. Correct / Forget Me", "memories.correct() fixes errors\nforget_space() erases all data"),
    ]
    
    try:
        font_s = ImageFont.truetype("arial.ttf", 22)
        font_d = ImageFont.truetype("arial.ttf", 16)
    except:
        font_s = ImageFont.load_default()
        font_d = ImageFont.load_default()
    
    for i, (title, desc) in enumerate(scenes):
        row = i // 2
        col = i % 2
        x = 100 + col * 920
        y = 380 + row * 200
        
        # Number badge
        draw.ellipse([x, y, x + 48, y + 48], fill=ACCENT_ORANGE)
        draw.text((x + 14, y + 8), str(i+1), font=font_s, fill=TEXT_WHITE)
        
        draw.text((x + 70, y), title, font=font_s, fill=TEXT_WHITE)
        for j, line in enumerate(desc.split('\n')):
            draw.text((x + 70, y + 55 + j * 24), line, font=font_d, fill=TEXT_GRAY)
    
    img.save(OUTPUT_DIR / "slide_04_demo.png")

def create_impact_slide():
    img = create_slide_bg("Impact", "Why Geniffy in the Core Flow Matters")
    draw = ImageDraw.Draw(img)
    
    impacts = [
        ("✅  Eliminates Repeated False Positives", "Whitelisted corporate domains & previously\nflagged phishing lookalikes remembered\nacross sessions — even on serverless Vercel"),
        ("✅  Zero-Stateless Cold Starts", "Geniffy preserves each user's security\ncontext across restarts & deployments"),
        ("✅  User Empowerment", "'What do you remember?', 'Correct',\n'Forget Me' — full control over memory"),
        ("✅  Test/Consented Data Only", "PII redacted via PIIRedactor before save\nRaw AI guesses never stored"),
    ]
    
    try:
        font_t = ImageFont.truetype("arial.ttf", 30)
        font_d = ImageFont.truetype("arial.ttf", 22)
    except:
        font_t = ImageFont.load_default()
        font_d = ImageFont.load_default()
    
    for i, (title, desc) in enumerate(impacts):
        y = 380 + i * 150
        draw.text((100, y), title, font=font_t, fill=ACCENT_GREEN)
        for j, line in enumerate(desc.split('\n')):
            draw.text((100, y + 45 + j * 30), line, font=font_d, fill=TEXT_GRAY)
    
    img.save(OUTPUT_DIR / "slide_05_impact.png")

def create_compliance_slide():
    img = create_slide_bg("Buildathon Compliance", "PS-06 Open Innovation — All Requirements Met")
    draw = ImageDraw.Draw(img)
    
    checks = [
        ("✅  Real problem & real users", "Students, freelancers, small teams facing\nsuspicious links daily"),
        ("✅  Working product, not a chatbot", "Full-stack scanner with 4 investigation\nmodes + persistent memory"),
        ("✅  Clear impact from memory", "Without Geniffy: cold start every time\nWith Geniffy: remembers your history"),
        ("✅  Geniffy in core flow", "briefing() before AI, memories.add()\nafter user decision, context() on demand"),
        ("✅  Memory carries the demo", "Remove Geniffy → key moment fails\n(Scan → no recall → no history)"),
        ("✅  Pre-existing work disclosed", "Built on CyberShield AI base\nOnly 12–19 Dec 2026 work scored"),
    ]
    
    try:
        font_t = ImageFont.truetype("arial.ttf", 28)
        font_d = ImageFont.truetype("arial.ttf", 20)
    except:
        font_t = ImageFont.load_default()
        font_d = ImageFont.load_default()
    
    for i, (title, desc) in enumerate(checks):
        y = 360 + i * 110
        draw.text((100, y), title, font=font_t, fill=ACCENT_GREEN)
        for j, line in enumerate(desc.split('\n')):
            draw.text((100, y + 38 + j * 26), line, font=font_d, fill=TEXT_GRAY)
    
    img.save(OUTPUT_DIR / "slide_06_compliance.png")

def create_links_slide():
    img = create_slide_bg("Links & Submission", "Ready for Buildathon 2026 Judging")
    draw = ImageDraw.Draw(img)
    
    links = [
        ("🌐  Live App", "https://threatix-ai-buildathon.vercel.app"),
        ("📦  GitHub Repo", "https://github.com/S0u1k/threatix-ai-buildathon"),
        ("📋  README (with Geniffy table)", "docs/THREATIX_PITCH_DECK_SLIDES.md"),
        ("📝  Dev Feedback Form", "Submitted: Geniffy feedback form"),
    ]
    
    try:
        font_t = ImageFont.truetype("arial.ttf", 32)
        font_d = ImageFont.truetype("arial.ttf", 24)
    except:
        font_t = ImageFont.load_default()
        font_d = ImageFont.load_default()
    
    for i, (title, url) in enumerate(links):
        y = 400 + i * 100
        draw.text((150, y), title, font=font_t, fill=ACCENT_ORANGE)
        draw.text((150, y + 45), url, font=font_d, fill=TEXT_GRAY)
    
    # Team
    draw.text((150, 850), "Team: Souvik Saha (@S0u1k) & Rupanjan Dutta", font=font_t, fill=TEXT_WHITE)
    draw.text((150, 900), "Built at Buildathon 2026 by Studio1  •  Memory by Geniffy", font=font_d, fill=TEXT_GRAY)
    
    img.save(OUTPUT_DIR / "slide_07_links.png")

def create_all_slides():
    """Generate all slide images"""
    print("Generating slides...")
    create_intro_slide()
    create_architecture_slide()
    create_geniffy_flow_slide()
    create_demo_slide()
    create_impact_slide()
    create_compliance_slide()
    create_links_slide()
    print(f"Slides saved to {OUTPUT_DIR}")

def generate_audio():
    """Generate TTS narration for each segment"""
    print("Generating narration...")
    
    segments = [
        ("01_intro", 
         "Welcome to Threatix AI — a memory-first cybersecurity URL and scam analyzer "
         "built for Buildathon 2026, Problem Statement 06: Open Innovation. "
         "The problem we're solving is simple but critical: standard URL checkers are completely stateless. "
         "Every scan starts from zero, forgetting which lookalike domains the user already encountered, "
         "which false positives they whitelisted, and which phishing campaigns keep targeting them."),
        
        ("02_architecture",
         "Threatix AI is built on four pillars. First, a stateless scanner covering URLs, messages, "
         "QR and UPI codes, and emails — all with SSRF protection and deep technical forensics. "
         "Second, Geniffy long-term memory — each user gets an isolated space where we persist "
         "scan outcomes and manual trust or phishing decisions. "
         "Third, a resilient multi-provider AI engine with Groq, Gemini, and OpenAI failover, "
         "guarded by an EvidenceValidator that eliminates hallucinations. "
         "And fourth, full user control: mark safe, flag phishing, correct memories, or invoke Forget Me."),
        
        ("03_geniffy_flow",
         "The Geniffy integration follows a four-step flow that is the core innovation. "
         "SAVE: we call memories.add to persist scan outcomes and user decisions into the user's isolated space. "
         "RETURN: when the user comes back — even in a new browser session — the X-Threatix-User header "
         "maps them to their same user_<id> Geniffy space. "
         "RETRIEVE: before the AI evaluates a threat, we call briefing with the current cue, "
         "and the user can ask context at any time: what do you remember? "
         "CONTINUE: the recalled threat context surfaces in the Memory Recall banner before the user acts, "
         "changing the outcome because the system remembers."),
        
        ("04_demo",
         "Let's walk through the live demo. First, scan a suspicious URL — say a phishing login page. "
         "The scanner runs DNS, TLS, redirect, and header forensics, plus multi-tier AI analysis. "
         "The Geniffy Memory Recall banner appears, showing any prior threat context from this user's history. "
         "The user marks this as 'Flag Phishing' — that decision is saved to Geniffy via memories.add. "
         "Now the user returns in a completely new session and scans the same URL. "
         "The Memory Recall banner instantly shows the prior flag. "
         "The user can also ask 'What do you remember?' and context returns the full history. "
         "And they have full control: correct any memory entry, or invoke Forget Me to erase their entire space."),
        
        ("05_impact",
         "Why does putting Geniffy in the core flow matter? Four reasons. "
         "First, it eliminates repeated false positives — whitelisted corporate domains and previously "
         "flagged phishing lookalikes are remembered across sessions, even on serverless Vercel deployments. "
         "Second, zero stateless cold starts — Geniffy preserves each user's security context across restarts. "
         "Third, user empowerment — the 'What do you remember?', 'Correct', and 'Forget Me' controls "
         "put the user in charge of their own threat history. "
         "Fourth, data safety — only test and consented data is stored, PII is redacted before save, "
         "and raw AI guesses are never persisted."),
        
        ("06_compliance",
         "Every Buildathon requirement is met. Real problem, real users — students, freelancers, "
         "and small teams facing suspicious links daily. Working product, not a chatbot — a full-stack "
         "scanner with four investigation modes plus persistent memory. Clear impact from memory: "
         "without Geniffy it's a cold start every time; with Geniffy it remembers your history. "
         "Geniffy is in the core flow: briefing before AI, memories.add after user decision, context on demand. "
         "Memory carries the demo: remove Geniffy and the key moment fails. "
         "And pre-existing work is disclosed — we built on our CyberShield AI base, and only the work "
         "from December 12th through 19th, 2026 is scored."),
        
        ("07_links",
         "All links for judging: the live app at threatix-ai-buildathon.vercel.app, "
         "the GitHub repository at github.com/S0u1k/threatix-ai-buildathon, "
         "the README with the Geniffy integration table, and the developer feedback form — submitted. "
         "Built by Souvik Saha and Rupanjan Dutta at Buildathon 2026 by Studio1, with memory by Geniffy. "
         "Thank you for watching.")
    ]
    
    for name, text in segments:
        audio_path = OUTPUT_DIR / f"audio_{name}.wav"
        if not audio_path.exists():
            print(f"  Generating {name}...")
            run_generate_tts(text, str(audio_path))
        else:
            print(f"  Skipping {name} (exists)")
    
    print("Audio generation complete")

def create_video_from_slides():
    """Create video by combining slides with audio using ffmpeg"""
    print("Creating video...")
    
    # Create a concat file for ffmpeg
    concat_file = OUTPUT_DIR / "concat.txt"
    with open(concat_file, 'w') as f:
        segments = [
            ("01_intro", 22),
            ("02_architecture", 28),
            ("03_geniffy_flow", 30),
            ("04_demo", 35),
            ("05_impact", 28),
            ("06_compliance", 25),
            ("07_links", 12),
        ]
        
        for name, duration in segments:
            slide = OUTPUT_DIR / f"slide_{name}.png"
            audio = OUTPUT_DIR / f"audio_{name}.wav"
            if slide.exists() and audio.exists():
                f.write(f"file '{slide.absolute()}'\n")
                f.write(f"duration {duration}\n")
            else:
                print(f"  Warning: Missing {slide} or {audio}")
        
        # Add last frame again
        last = OUTPUT_DIR / f"slide_07_links.png"
        if last.exists():
            f.write(f"file '{last.absolute()}'\n")
    
    output_video = OUTPUT_DIR / "Threatix_AI_Demo_3min.mp4"
    
    cmd = [
        "ffmpeg", "-y",
        "-f", "concat", "-safe", "0",
        "-i", str(concat_file),
        "-i", str(OUTPUT_DIR / "audio_01_intro.wav"),  # We'll use filter_complex for all audio
        "-c:v", "libx264", "-pix_fmt", "yuv420p",
        "-r", str(FPS),
        "-c:a", "aac", "-b:a", "128k",
        "-shortest",
        str(output_video)
    ]
    
    # Better approach: use filter_complex to concatenate both video and audio
    filter_inputs = []
    filter_parts = []
    for i, (name, duration) in enumerate(segments):
        slide = OUTPUT_DIR / f"slide_{name}.png"
        audio = OUTPUT_DIR / f"audio_{name}.wav"
        if slide.exists() and audio.exists():
            filter_inputs.extend(["-loop", "1", "-t", str(duration), "-i", str(slide), "-i", str(audio)])
            filter_parts.append(f"[{2*i}:v][{2*i+1}:a]")
    
    filter_complex = "".join(filter_parts) + f"concat=n={len(segments)}:v=1:a=1[outv][outa]"
    
    cmd2 = [
        "ffmpeg", "-y"
    ] + filter_inputs + [
        "-filter_complex", filter_complex,
        "-map", "[outv]", "-map", "[outa]",
        "-c:v", "libx264", "-pix_fmt", "yuv420p",
        "-r", str(FPS),
        "-c:a", "aac", "-b:a", "128k",
        str(output_video)
    ]
    
    print("Running ffmpeg...")
    result = subprocess.run(cmd2, capture_output=True, text=True)
    if result.returncode == 0:
        print(f"Video created: {output_video}")
        print(f"Size: {output_video.stat().st_size / 1024 / 1024:.1f} MB")
    else:
        print(f"ffmpeg error: {result.stderr}")
        # Fallback: simpler approach
        print("Trying simpler approach...")
        simple_cmd = [
            "ffmpeg", "-y",
            "-f", "concat", "-safe", "0",
            "-i", str(concat_file),
            "-c:v", "libx264", "-pix_fmt", "yuv420p",
            "-r", str(FPS),
            str(OUTPUT_DIR / "video_no_audio.mp4")
        ]
        subprocess.run(simple_cmd, check=True)
        
        # Concat all audio
        audio_concat = OUTPUT_DIR / "audio_concat.txt"
        with open(audio_concat, 'w') as f:
            for name, _ in segments:
                audio = OUTPUT_DIR / f"audio_{name}.wav"
                if audio.exists():
                    f.write(f"file '{audio.absolute()}'\n")
        
        subprocess.run([
            "ffmpeg", "-y", "-f", "concat", "-safe", "0",
            "-i", str(audio_concat),
            "-c:a", "aac", "-b:a", "128k",
            str(OUTPUT_DIR / "audio_all.aac")
        ], check=True)
        
        # Merge
        subprocess.run([
            "ffmpeg", "-y",
            "-i", str(OUTPUT_DIR / "video_no_audio.mp4"),
            "-i", str(OUTPUT_DIR / "audio_all.aac"),
            "-c:v", "copy", "-c:a", "aac", "-shortest",
            str(output_video)
        ], check=True)
        print(f"Video created: {output_video}")

def main():
    print("=" * 60)
    print("Threatix AI - 3 Minute Demo Video Generator")
    print("=" * 60)
    
    create_all_slides()
    generate_audio()
    create_video_from_slides()
    
    output = OUTPUT_DIR / "Threatix_AI_Demo_3min.mp4"
    if output.exists():
        print(f"\n✅ SUCCESS! Video saved to: {output}")
        print(f"   Size: {output.stat().st_size / 1024 / 1024:.1f} MB")
    else:
        print("\n❌ Video creation failed")

if __name__ == "__main__":
    main()