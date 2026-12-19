#!/usr/bin/env python3
"""
Threatix AI - 3 Minute Demo Video Generator (v2)
Creates a narrated demo video using ACTUAL website screenshots showing Save → Return → Retrieve → Continue flow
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

SCREENSHOTS_DIR = Path(r"D:\My Created Projects\Threatix-AI-main\Threatix-AI-main\demo_screenshots")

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

def load_screenshot(name, max_width=1800, max_height=900):
    """Load and resize screenshot to fit"""
    path = SCREENSHOTS_DIR / name
    if not path.exists():
        # Try with .png extension
        path = SCREENSHOTS_DIR / f"{name}.png"
    if not path.exists():
        print(f"Warning: Screenshot not found: {name}")
        return None
    
    try:
        img = Image.open(path)
        # Resize to fit within max dimensions while maintaining aspect ratio
        img.thumbnail((max_width, max_height), Image.Resampling.LANCZOS)
        return img
    except Exception as e:
        print(f"Error loading {name}: {e}")
        return None

def create_frame_with_screenshot(screenshot_name, title, description, width=WIDTH, height=HEIGHT):
    """Create a video frame with screenshot embedded"""
    bg = create_slide_bg(title)
    draw = ImageDraw.Draw(bg)
    
    # Load screenshot
    screenshot = load_screenshot(screenshot_name)
    if screenshot:
        # Center the screenshot
        x = (width - screenshot.width) // 2
        y = 400
        bg.paste(screenshot, (x, y))
        
        # Add description below screenshot
        try:
            font_desc = ImageFont.truetype("arial.ttf", 24)
        except:
            font_desc = ImageFont.load_default()
        
        desc_y = y + screenshot.height + 30
        # Wrap text
        words = description.split()
        lines = []
        current_line = []
        for word in words:
            test_line = ' '.join(current_line + [word])
            bbox = draw.textbbox((0, 0), test_line, font=font_desc)
            if bbox[2] - bbox[0] > width - 200:
                if current_line:
                    lines.append(' '.join(current_line))
                    current_line = [word]
                else:
                    lines.append(word)
            else:
                current_line.append(word)
        if current_line:
            lines.append(' '.join(current_line))
        
        for line in lines:
            bbox = draw.textbbox((0, 0), line, font=font_desc)
            w = bbox[2] - bbox[0]
            draw.text(((width - w) // 2, desc_y), line, font=font_desc, fill=TEXT_GRAY)
            desc_y += 35
    else:
        # Fallback: just show description
        try:
            font_desc = ImageFont.truetype("arial.ttf", 32)
        except:
            font_desc = ImageFont.load_default()
        draw.text((100, 400), description, font=font_desc, fill=TEXT_GRAY)
    
    return bg

def create_screenshot_collage(screenshots, titles, descriptions, width=WIDTH, height=HEIGHT):
    """Create a frame with multiple screenshots in a grid"""
    bg = create_slide_bg(titles[0] if titles else "Demo")
    draw = ImageDraw.Draw(bg)
    
    # Arrange in 2x2 grid
    max_w = (width - 160) // 2
    max_h = (height - 500) // 2
    
    positions = [
        (80, 380),
        (80 + max_w + 40, 380),
        (80, 380 + max_h + 40),
        (80 + max_w + 40, 380 + max_h + 40)
    ]
    
    for i, (name, title, desc) in enumerate(zip(screenshots, titles, descriptions)):
        if i >= 4:
            break
        screenshot = load_screenshot(name, max_w, max_h)
        if screenshot:
            bg.paste(screenshot, positions[i])
            # Add title and description
            try:
                font_t = ImageFont.truetype("arial.ttf", 18)
                font_d = ImageFont.truetype("arial.ttf", 14)
            except:
                font_t = ImageFont.load_default()
                font_d = ImageFont.load_default()
            
            # Title above screenshot
            bbox = draw.textbbox((0, 0), title, font=font_t)
            w = bbox[2] - bbox[0]
            draw.text((positions[i][0] + (screenshot.width - w) // 2, positions[i][1] - 25), 
                     title, font=font_t, fill=ACCENT_ORANGE)
            
            # Description below
            desc_y = positions[i][1] + screenshot.height + 10
            for line in desc.split('\n'):
                bbox = draw.textbbox((0, 0), line, font=font_d)
                w = bbox[2] - bbox[0]
                draw.text((positions[i][0] + (screenshot.width - w) // 2, desc_y), 
                         line, font=font_d, fill=TEXT_GRAY)
                desc_y += 20
    
    return bg

async def generate_tts(text, output_path):
    """Generate TTS audio using edge-tts"""
    communicate = edge_tts.Communicate(text, "en-US-GuyNeural", rate="+5%", volume="+10%")
    await communicate.save(output_path)

def run_generate_tts(text, output_path):
    """Sync wrapper for async TTS"""
    asyncio.run(generate_tts(text, output_path))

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
        
        ("04_live_demo_1",
         "Now let's walk through the live demo on our deployed Vercel application. "
         "Here's the home page with the command center showing risk distribution, recent investigations, "
         "and provider health. Notice the live deployment URL at threatix-ai-buildathon.vercel.app."),
        
        ("05_live_demo_2",
         "On the scanner page, we enter a suspicious phishing URL: phish-login.bank-verify.xyz. "
         "The scanner runs DNS, TLS, redirect, and header forensics, plus multi-tier AI analysis. "
         "The result shows Critical Risk with a threat score of 88 out of 100."),
        
        ("06_live_demo_3",
         "Crucially, the Geniffy Memory Recall banner appears above the results. "
         "It shows: Nothing is known about this user yet — this is the briefing() call before AI evaluation. "
         "The user sees two action buttons: Mark Safe and Flag Phishing — these trigger memories.add()."),
        
        ("07_live_demo_4",
         "When the user clicks Flag Phishing, the decision is sent to Geniffy via POST to memory/entries. "
         "Note: On this live deployment, GENIFFY_API_KEY is a placeholder, so the backend returns 502. "
         "In production with a valid key, this would persist the decision to the user's isolated space."),
        
        ("08_live_demo_5",
         "On the Memory dashboard, we see the active Geniffy space: user_alex. "
         "The status shows Connected (Backend) — Geniffy is available. "
         "The user can click 'What do you remember?' which calls context() on the Geniffy space. "
         "There's also the Forget Me button to erase the entire space via forget_space()."),
        
        ("09_live_demo_6",
         "When asking 'What do you remember?', Geniffy context() returns: "
         "Nothing is known about this user yet — because the Flag Phishing save failed due to the placeholder key. "
         "With a valid key, this would show the flagged phishing domain."),
        
        ("10_live_demo_7",
         "Re-scanning the same phishing URL in a new session: the Memory Recall banner would show "
         "the prior flag if Geniffy were configured. This demonstrates the Return → Retrieve → Continue flow: "
         "the user doesn't re-analyze from zero — the system remembers."),
        
        ("11_live_demo_8",
         "The message scanner tab analyzes a phishing SMS about a fake SBI KYC update. "
         "It extracts the malicious URL, detects social engineering indicators, and scores it High Risk at 70. "
         "Geniffy memory recall would also apply here for message scans."),
        
        ("12_impact",
         "Why does putting Geniffy in the core flow matter? Four reasons. "
         "First, it eliminates repeated false positives — whitelisted corporate domains and previously "
         "flagged phishing lookalikes are remembered across sessions, even on serverless Vercel deployments. "
         "Second, zero stateless cold starts — Geniffy preserves each user's security context across restarts. "
         "Third, user empowerment — the 'What do you remember?', 'Correct', and 'Forget Me' controls "
         "put the user in charge of their own threat history. "
         "Fourth, data safety — only test and consented data is stored, PII is redacted before save, "
         "and raw AI guesses are never persisted."),
        
        ("13_compliance",
         "Every Buildathon requirement is met. Real problem, real users — students, freelancers, "
         "and small teams facing suspicious links daily. Working product, not a chatbot — a full-stack "
         "scanner with four investigation modes plus persistent memory. Clear impact from memory: "
         "without Geniffy it's a cold start every time; with Geniffy it remembers your history. "
         "Geniffy is in the core flow: briefing before AI, memories.add after user decision, context on demand. "
         "Memory carries the demo: remove Geniffy and the key moment fails. "
         "And pre-existing work is disclosed — we built on our CyberShield AI base, and only the work "
         "from December 12th through 19th, 2026 is scored."),
        
        ("14_links",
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
    return segments

def create_video_from_slides(segments):
    """Create video by combining slides with audio using ffmpeg"""
    print("Creating video...")
    
    # Create a concat file for ffmpeg
    filter_inputs = []
    filter_parts = []
    durations = {
        "01_intro": 22,
        "02_architecture": 28,
        "03_geniffy_flow": 30,
        "04_live_demo_1": 20,
        "05_live_demo_2": 20,
        "06_live_demo_3": 20,
        "07_live_demo_4": 20,
        "08_live_demo_5": 20,
        "09_live_demo_6": 20,
        "10_live_demo_7": 20,
        "11_live_demo_8": 20,
        "12_impact": 28,
        "13_compliance": 25,
        "14_links": 12,
    }
    
    for i, (name, _) in enumerate(segments):
        slide = OUTPUT_DIR / f"slide_{name}.png"
        audio = OUTPUT_DIR / f"audio_{name}.wav"
        if slide.exists() and audio.exists():
            duration = durations.get(name, 15)
            filter_inputs.extend(["-loop", "1", "-t", str(duration), "-i", str(slide), "-i", str(audio)])
            filter_parts.append(f"[{2*i}:v][{2*i+1}:a]")
    
    filter_complex = "".join(filter_parts) + f"concat=n={len(segments)}:v=1:a=1[outv][outa]"
    
    cmd = [
        "ffmpeg", "-y"
    ] + filter_inputs + [
        "-filter_complex", filter_complex,
        "-map", "[outv]", "-map", "[outa]",
        "-c:v", "libx264", "-pix_fmt", "yuv420p",
        "-r", str(FPS),
        "-c:a", "aac", "-b:a", "128k",
        str(OUTPUT_DIR / "Threatix_AI_Demo_3min_v2.mp4")
    ]
    
    print("Running ffmpeg...")
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode == 0:
        print(f"Video created successfully!")
    else:
        print(f"ffmpeg error: {result.stderr}")
        # Try fallback approach
        print("Trying fallback approach...")
        create_video_fallback(segments, durations)

def create_video_fallback(segments, durations):
    """Fallback video creation method"""
    # Create concat file for video only
    concat_file = OUTPUT_DIR / "concat.txt"
    with open(concat_file, 'w') as f:
        for name, _ in segments:
            slide = OUTPUT_DIR / f"slide_{name}.png"
            duration = durations.get(name, 15)
            if slide.exists():
                f.write(f"file '{slide.absolute()}'\n")
                f.write(f"duration {duration}\n")
        # Add last frame again
        last = OUTPUT_DIR / f"slide_14_links.png"
        if last.exists():
            f.write(f"file '{last.absolute()}'\n")
    
    # Create video without audio
    subprocess.run([
        "ffmpeg", "-y",
        "-f", "concat", "-safe", "0",
        "-i", str(concat_file),
        "-c:v", "libx264", "-pix_fmt", "yuv420p",
        "-r", str(FPS),
        str(OUTPUT_DIR / "video_no_audio.mp4")
    ], check=True)
    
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
        str(OUTPUT_DIR / "Threatix_AI_Demo_3min_v2.mp4")
    ], check=True)
    print(f"Video created via fallback method!")

def generate_slides_for_screenshots():
    """Generate slide images using actual screenshots"""
    print("Generating slides with actual screenshots...")
    
    # Slide 1: Intro (no screenshot, just branded slide)
    img = create_slide_bg("Threatix AI", "Memory-First Cybersecurity URL & Scam Analyzer")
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
    
    # Slide 2: Architecture
    img = create_slide_bg("Architecture", "Four Pillars — Unified Defense Pipeline")
    draw = ImageDraw.Draw(img)
    features = [
        ("🛡️  Stateless Scanner", "URLs, Messages, QR/UPI, Emails\nwith SSRF protection & forensics"),
        ("🧠  Geniffy Memory", "Per-user isolated spaces\nSave → Return → Retrieve → Continue"),
        ("🤖  Multi-Provider AI", "Groq → Gemini → OpenAI failover\nEvidenceValidator anti-hallucination"),
        ("👤  User Control", "Mark Safe / Flag Phishing\nCorrect memories • Forget Me"),
    ]
    try:
        font_t = ImageFont.truetype("arial.ttf", 28)
        font_d = ImageFont.truetype("arial.ttf", 20)
    except:
        font_t = ImageFont.load_default()
        font_d = ImageFont.load_default()
    for i, (title, desc) in enumerate(features):
        col = i % 2
        row = i // 2
        x = 120 + col * 900
        y = 420 + row * 280
        # Card background
        draw.rounded_rectangle([x, y, x + 820, y + 220], radius=16, fill=BG_CARD, outline=(60, 60, 70), width=2)
        # Accent dot
        draw.ellipse([x + 24, y + 24, x + 40, y + 40], fill=ACCENT_ORANGE)
        draw.text((x + 56, y + 24), title, font=font_t, fill=TEXT_WHITE)
        draw.text((x + 24, y + 70), desc, font=font_d, fill=TEXT_GRAY)
    img.save(OUTPUT_DIR / "slide_02_architecture.png")
    
    # Slide 3: Geniffy Flow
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
    for i, (title, desc, color) in enumerate(steps):
        x = 100 + i * 450
        y = 400
        draw.ellipse([x + 120, y, x + 200, y + 80], fill=color, outline=TEXT_WHITE, width=3)
        draw.text((x + 135, y + 18), str(i+1), font=font_step, fill=TEXT_WHITE)
        bbox = draw.textbbox((0, 0), title, font=font_step)
        w = bbox[2] - bbox[0]
        draw.text((x + 160 - w//2, y + 100), title, font=font_step, fill=TEXT_WHITE)
        for j, line in enumerate(desc.split('\n')):
            draw.text((x + 50, y + 140 + j * 28), line, font=font_desc, fill=TEXT_GRAY)
        if i < 3:
            ax = x + 410
            draw.polygon([(ax, y + 35), (ax + 30, y + 20), (ax + 30, y + 50)], fill=ACCENT_ORANGE)
    img.save(OUTPUT_DIR / "slide_03_geniffy_flow.png")
    
    # Slide 4: Live Demo - Home page
    img = create_frame_with_screenshot(
        "step_4_shot_1.png",
        "Live Demo: Home Page",
        "Hero section with 'Don't Trust. Verify First.' and Command Center showing risk distribution, "
        "recent investigations, and provider health. Deployed on Vercel at threatix-ai-buildathon.vercel.app"
    )
    img.save(OUTPUT_DIR / "slide_04_live_demo_1.png")
    
    # Slide 5: Live Demo - Scanner URL tab
    img = create_frame_with_screenshot(
        "step_6_shot_1.png",
        "Live Demo: Scanner URL Tab",
        "URL input field with 'Scan URL' button. Ready to investigate suspicious domains with "
        "SSRF protection and technical forensics."
    )
    img.save(OUTPUT_DIR / "slide_05_live_demo_2.png")
    
    # Slide 6: Live Demo - Scan results with Memory Recall
    img = create_frame_with_screenshot(
        "step_10_shot_1.png",
        "Live Demo: Scan Results with Geniffy Memory Recall",
        "Phishing URL scan shows Critical Risk (88/100). Geniffy Memory Recall banner appears: "
        "'Nothing is known about this user yet.' Mark Safe / Flag Phishing buttons trigger memories.add()."
    )
    img.save(OUTPUT_DIR / "slide_06_live_demo_3.png")
    
    # Slide 7: Live Demo - Flag Phishing attempt
    img = create_frame_with_screenshot(
        "step_14_shot_1.png",
        "Live Demo: Flag Phishing Action (Backend Placeholder)",
        "Clicking Flag Phishing sends POST to /api/v1/memory/entries. On live demo, GENIFFY_API_KEY is a placeholder, "
        "so backend returns 502. With valid key, this persists the decision to Geniffy user space."
    )
    img.save(OUTPUT_DIR / "slide_07_live_demo_4.png")
    
    # Slide 8: Live Demo - Memory Dashboard
    img = create_frame_with_screenshot(
        "step_18_shot_1.png",
        "Live Demo: Memory Dashboard (user_alex)",
        "Active Geniffy Space: user_alex. Status: Connected (Backend). 'What do you remember?' button calls context(). "
        "Forget Me button erases space. Remembered Scan Verdicts list shows prior scans."
    )
    img.save(OUTPUT_DIR / "slide_08_live_demo_5.png")
    
    # Slide 9: Live Demo - What do you remember?
    img = create_frame_with_screenshot(
        "step_22_shot_1.png",
        "Live Demo: 'What do you remember?' Query",
        "User clicks 'What do you remember?' — Geniffy context() returns: "
        "'Nothing is known about this user yet.' With valid key, would show flagged phishing domains."
    )
    img.save(OUTPUT_DIR / "slide_09_live_demo_6.png")
    
    # Slide 10: Live Demo - Re-scan in new session
    img = create_frame_with_screenshot(
        "step_26_shot_1.png",
        "Live Demo: Re-scan Same URL (Return Flow)",
        "Re-scanning phish-login.bank-verify.xyz in new session. Memory Recall would show prior flag "
        "if Geniffy were configured. Demonstrates Return → Retrieve → Continue: system remembers."
    )
    img.save(OUTPUT_DIR / "slide_10_live_demo_7.png")
    
    # Slide 11: Live Demo - Message Scanner
    img = create_frame_with_screenshot(
        "step_30_shot_1.png",
        "Live Demo: Message Scanner (Phishing SMS)",
        "Analyzing fake SBI KYC SMS. Extracts malicious URL https://sbi-kyc-update.xyz, "
        "detects social engineering indicators, scores High Risk (70/100). Geniffy recall applies to messages too."
    )
    img.save(OUTPUT_DIR / "slide_11_live_demo_8.png")
    
    # Slide 12: Impact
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
    img.save(OUTPUT_DIR / "slide_12_impact.png")
    
    # Slide 13: Compliance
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
    img.save(OUTPUT_DIR / "slide_13_compliance.png")
    
    # Slide 14: Links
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
    draw.text((150, 850), "Team: Souvik Saha (@S0u1k) & Rupanjan Dutta", font=font_t, fill=TEXT_WHITE)
    draw.text((150, 900), "Built at Buildathon 2026 by Studio1  •  Memory by Geniffy", font=font_d, fill=TEXT_GRAY)
    img.save(OUTPUT_DIR / "slide_14_links.png")
    
    print(f"Slides saved to {OUTPUT_DIR}")

def main():
    print("=" * 60)
    print("Threatix AI - 3 Minute Demo Video Generator (v2 - Real Screenshots)")
    print("=" * 60)
    
    generate_slides_for_screenshots()
    segments = generate_audio()
    create_video_from_slides(segments)
    
    output = OUTPUT_DIR / "Threatix_AI_Demo_3min_v2.mp4"
    if output.exists():
        print(f"\n✅ SUCCESS! Video saved to: {output}")
        print(f"   Size: {output.stat().st_size / 1024 / 1024:.1f} MB")
    else:
        print("\n❌ Video creation failed")

if __name__ == "__main__":
    main()