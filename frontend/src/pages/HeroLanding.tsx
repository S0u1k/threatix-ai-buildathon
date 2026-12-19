import React, { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { Dashboard } from './Dashboard';

const VIDEO_URL =
  'https://d8j0ntlcm91z4.cloudfront.net/user_38xzZboKViGWJOttwIXH07lWA1P/hf_20260530_042513_df96a13b-6155-4f6e-8b93-c9dee66fba08.mp4';
const HERO_HEADLINE = "Don't Trust. Verify First.";
const HERO_SUBHEADING = 'Your digital safety starts with a single scan.';
const HERO_DESCRIPTION =
  'Threatix AI analyzes suspicious URLs, messages, emails, and QR codes to detect potential scams, uncover hidden threats, and help you make safer decisions online.';
const SAMPLE_URL = 'https://example.com';

// The source video turns from full-left (0.0s) through center (~1.02s) to full-right (~2.05s),
// then holds the right pose for the remainder of the clip.
const ACTIVE_RANGE_END_SECONDS = 2.05;
const SAMPLE_FRAME_COUNT = 52;
// Switch canvas on seamlessly once coarse binary-subdivision frames cover the full arc (~17 frames).
const CANVAS_HANDOFF_FRAME_COUNT = 17;

/** Build binary-subdivision index order prioritizing center, left, right, then progressive midpoints. */
function buildProgressiveFrameOrder(count: number): number[] {
  if (count <= 0) return [];
  const visited = new Uint8Array(count);
  const order: number[] = [];
  const push = (idx: number) => {
    if (idx >= 0 && idx < count && !visited[idx]) {
      visited[idx] = 1;
      order.push(idx);
    }
  };

  // Seed critical poses first: center, extreme left, extreme right, quarters.
  push(Math.floor((count - 1) / 2));
  push(0);
  push(count - 1);
  push(Math.floor((count - 1) * 0.25));
  push(Math.floor((count - 1) * 0.75));

  // Breadth-first interval bisection to densify left-center-right evenly.
  const queue: Array<[number, number]> = [
    [0, Math.floor((count - 1) * 0.25)],
    [Math.floor((count - 1) * 0.25), Math.floor((count - 1) / 2)],
    [Math.floor((count - 1) / 2), Math.floor((count - 1) * 0.75)],
    [Math.floor((count - 1) * 0.75), count - 1],
  ];

  while (queue.length > 0) {
    const [lo, hi] = queue.shift()!;
    if (hi - lo <= 1) continue;
    const mid = Math.floor((lo + hi) / 2);
    push(mid);
    queue.push([lo, mid], [mid, hi]);
  }

  for (let i = 0; i < count; i += 1) {
    push(i);
  }
  return order;
}

/** Find nearest decoded frame index in a progressively populated sparse bitmap array. */
function findNearestDecodedIndex(frames: Array<ImageBitmap | null>, targetIdx: number): number {
  if (frames[targetIdx]) return targetIdx;
  const maxDist = frames.length;
  for (let offset = 1; offset < maxDist; offset += 1) {
    const left = targetIdx - offset;
    if (left >= 0 && frames[left]) return left;
    const right = targetIdx + offset;
    if (right < frames.length && frames[right]) return right;
  }
  return -1;
}

const ACTION_PILLS = [
  { label: 'Scan a URL', to: '/scanner?tab=url' },
  { label: 'Analyze a message', to: '/scanner?tab=message' },
  { label: 'View scan history', to: '/history' },
];

export const HeroLanding: React.FC = () => {
  const heroSectionRef = useRef<HTMLElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);

  const framesRef = useRef<Array<ImageBitmap | null>>([]);
  const framesReadyRef = useRef<boolean>(false);
  const decodedCountRef = useRef<number>(0);
  const decodeDimsRef = useRef<{ w: number; h: number }>({ w: 1280, h: 720 });
  const startDecodeRef = useRef<(() => void) | null>(null);
  const decodeStartedRef = useRef<boolean>(false);
  const mountedRef = useRef<boolean>(true);

  // Normalized horizontal cursor position in [0, 1] (0 = left, 0.5 = center, 1 = right)
  const targetNormalizedXRef = useRef<number>(0.5);
  const currentNormalizedXRef = useRef<number>(0.5);
  const lastDrawnFrameRef = useRef<number>(-1);
  const canvasSizeRef = useRef<{ w: number; h: number }>({ w: 0, h: 0 });

  const isSeekingRef = useRef<boolean>(false);
  const hasQueuedSeekRef = useRef<boolean>(false);
  const queuedTimeRef = useRef<number>(0);
  const seekTimeoutRef = useRef<number | null>(null);
  const warmupTimerRef = useRef<number | null>(null);
  const lastTimeRef = useRef<number>(performance.now());
  const rafIdRef = useRef<number>(0);

  const [canvasActive, setCanvasActive] = useState(false);
  const [pillsVisible, setPillsVisible] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setPillsVisible(true);
    }, 300);
    return () => window.clearTimeout(timer);
  }, []);

  // Draw a source frame onto the stationary canvas with exact CSS `object-cover` (70% center) framing
  const drawCoverFrame = (source: CanvasImageSource, srcW: number, srcH: number) => {
    const canvas = canvasRef.current;
    if (!canvas || !srcW || !srcH) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const cw = canvas.width;
    const ch = canvas.height;
    if (!cw || !ch) return;

    const scale = Math.max(cw / srcW, ch / srcH);
    const drawW = srcW * scale;
    const drawH = srcH * scale;
    const offsetX = (cw - drawW) * 0.7;
    const offsetY = (ch - drawH) * 0.5;

    ctx.drawImage(source, offsetX, offsetY, drawW, drawH);
  };

  // Pre-decode bidirectional range [0.0s .. ACTIVE_RANGE_END_SECONDS] in progressive anchor order
  useEffect(() => {
    mountedRef.current = true;
    const motionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
    if (motionQuery.matches) {
      return;
    }

    let cancelled = false;
    let blobObjectUrl: string | null = null;
    const decoder = document.createElement('video');
    decoder.crossOrigin = 'anonymous';
    decoder.muted = true;
    decoder.playsInline = true;
    decoder.preload = 'auto';

    const cachedBitmaps: Array<ImageBitmap | null> = new Array(SAMPLE_FRAME_COUNT).fill(null);
    framesRef.current = cachedBitmaps;
    framesReadyRef.current = false;
    decodedCountRef.current = 0;
    decodeStartedRef.current = false;

    const cleanupBitmaps = () => {
      for (let i = 0; i < cachedBitmaps.length; i += 1) {
        const bmp = cachedBitmaps[i];
        if (bmp) {
          try {
            bmp.close();
          } catch {
            // Ignore already closed bitmaps
          }
          cachedBitmaps[i] = null;
        }
      }
      framesRef.current = [];
      framesReadyRef.current = false;
      decodedCountRef.current = 0;
    };

    const handoffToCanvas = () => {
      if (cancelled || !mountedRef.current || framesReadyRef.current) return;
      const targetIdx = Math.max(
        0,
        Math.min(
          SAMPLE_FRAME_COUNT - 1,
          Math.round(currentNormalizedXRef.current * (SAMPLE_FRAME_COUNT - 1))
        )
      );
      const nearestIdx = findNearestDecodedIndex(cachedBitmaps, targetIdx);
      const video = videoRef.current;

      // Paint current pose onto canvas BEFORE revealing it so handoff is seamless without flicker
      if (video && video.readyState >= 2 && video.videoWidth && video.videoHeight) {
        drawCoverFrame(video, video.videoWidth, video.videoHeight);
      } else if (nearestIdx >= 0 && cachedBitmaps[nearestIdx]) {
        const bmp = cachedBitmaps[nearestIdx]!;
        drawCoverFrame(bmp, bmp.width, bmp.height);
        lastDrawnFrameRef.current = nearestIdx;
      }

      framesReadyRef.current = true;
      setCanvasActive(true);
    };

    const predecodeProgressive = async () => {
      const duration = decoder.duration;
      if (!duration || Number.isNaN(duration) || cancelled) return;

      const activeEnd = Math.min(duration - 0.04, ACTIVE_RANGE_END_SECONDS);
      const targetWidth = Math.min(decoder.videoWidth || 1280, 1280);
      const targetHeight = decoder.videoHeight
        ? Math.round((decoder.videoHeight / (decoder.videoWidth || 1280)) * targetWidth)
        : 720;
      decodeDimsRef.current = { w: targetWidth, h: targetHeight };

      const order = buildProgressiveFrameOrder(SAMPLE_FRAME_COUNT);

      for (let k = 0; k < order.length; k += 1) {
        if (cancelled) break;
        const idx = order[k];
        if (cachedBitmaps[idx]) continue;

        const t = (idx / (SAMPLE_FRAME_COUNT - 1)) * activeEnd;

        if (Math.abs(decoder.currentTime - t) >= 0.005) {
          await new Promise<void>((resolve) => {
            let settled = false;
            const doneSeek = () => {
              if (settled) return;
              settled = true;
              decoder.removeEventListener('seeked', doneSeek);
              window.clearTimeout(safetyTimer);
              resolve();
            };
            const safetyTimer = window.setTimeout(doneSeek, 900);
            decoder.addEventListener('seeked', doneSeek);
            decoder.currentTime = t;
          });
        }

        if (cancelled) break;
        if (cachedBitmaps[idx]) continue;

        try {
          const bitmap = await createImageBitmap(decoder, {
            resizeWidth: targetWidth,
            resizeHeight: targetHeight,
            resizeQuality: 'medium',
          });
          if (cancelled) {
            bitmap.close();
            break;
          }
          cachedBitmaps[idx] = bitmap;
          decodedCountRef.current += 1;
          lastDrawnFrameRef.current = -1;

          if (!framesReadyRef.current && decodedCountRef.current >= CANVAS_HANDOFF_FRAME_COUNT) {
            handoffToCanvas();
          }
        } catch {
          cleanupBitmaps();
          return;
        }
      }

      if (!cancelled && !framesReadyRef.current && decodedCountRef.current > 0) {
        handoffToCanvas();
      }
    };

    const onLoadedData = () => {
      predecodeProgressive();
    };

    startDecodeRef.current = () => {
      if (cancelled || decodeStartedRef.current) return;
      decodeStartedRef.current = true;
      decoder.addEventListener('loadeddata', onLoadedData, { once: true });

      // Load via single cached CORS fetch into an in-memory Blob URL so seeks skip network range latency
      fetch(VIDEO_URL, { mode: 'cors' })
        .then((res) => (res.ok ? res.blob() : Promise.reject(new Error('Video fetch failed'))))
        .then((blob) => {
          if (cancelled) return;
          blobObjectUrl = URL.createObjectURL(blob);
          decoder.src = blobObjectUrl;
          decoder.load();
        })
        .catch(() => {
          if (cancelled) return;
          decoder.src = VIDEO_URL;
          decoder.load();
        });
    };

    // Fallback trigger in case video events take longer to fire canplaythrough
    const fallbackStartTimer = window.setTimeout(() => {
      startDecodeRef.current?.();
    }, 900);

    return () => {
      cancelled = true;
      mountedRef.current = false;
      window.clearTimeout(fallbackStartTimer);
      if (warmupTimerRef.current !== null) {
        window.clearTimeout(warmupTimerRef.current);
        warmupTimerRef.current = null;
      }
      if (seekTimeoutRef.current !== null) {
        window.clearTimeout(seekTimeoutRef.current);
        seekTimeoutRef.current = null;
      }
      startDecodeRef.current = null;
      decoder.removeEventListener('loadeddata', onLoadedData);
      decoder.removeAttribute('src');
      decoder.load();
      if (blobObjectUrl) {
        URL.revokeObjectURL(blobObjectUrl);
        blobObjectUrl = null;
      }
      cleanupBitmaps();
    };
  }, []);

  // Maintain crisp HiDPI canvas sizing only when viewport/hero size changes
  useEffect(() => {
    const syncCanvasSize = () => {
      const hero = heroSectionRef.current;
      const canvas = canvasRef.current;
      if (!hero || !canvas) return;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = Math.max(1, Math.round(hero.clientWidth * dpr));
      const h = Math.max(1, Math.round(hero.clientHeight * dpr));
      if (canvasSizeRef.current.w !== w || canvasSizeRef.current.h !== h) {
        canvas.width = w;
        canvas.height = h;
        canvasSizeRef.current = { w, h };
        lastDrawnFrameRef.current = -1;
        if (framesReadyRef.current && framesRef.current.length > 0) {
          const frames = framesRef.current;
          const idx = Math.max(
            0,
            Math.min(
              frames.length - 1,
              Math.round(currentNormalizedXRef.current * (frames.length - 1))
            )
          );
          const drawIdx = findNearestDecodedIndex(frames, idx);
          if (drawIdx >= 0 && frames[drawIdx]) {
            const bmp = frames[drawIdx]!;
            drawCoverFrame(bmp, bmp.width, bmp.height);
            lastDrawnFrameRef.current = drawIdx;
          }
        }
      }
    };

    syncCanvasSize();
    window.addEventListener('resize', syncCanvasSize, { passive: true });
    return () => window.removeEventListener('resize', syncCanvasSize);
  }, []);

  // Single 60 FPS requestAnimationFrame loop mapping normalizedX = mouseX / window.innerWidth symmetrically
  useEffect(() => {
    const motionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
    if (motionQuery.matches) {
      return;
    }

    const handlePointer = (clientX: number) => {
      const width = window.innerWidth || 1;
      targetNormalizedXRef.current = Math.max(0, Math.min(1, clientX / width));
    };

    const handleMouseMove = (event: MouseEvent) => {
      handlePointer(event.clientX);
    };

    const handleTouchMove = (event: TouchEvent) => {
      if (event.touches.length > 0) {
        handlePointer(event.touches[0].clientX);
      }
    };

    lastTimeRef.current = performance.now();

    const triggerVideoSeek = (video: HTMLVideoElement, targetTime: number) => {
      if (!isSeekingRef.current) {
        isSeekingRef.current = true;
        hasQueuedSeekRef.current = false;
        if (seekTimeoutRef.current !== null) {
          window.clearTimeout(seekTimeoutRef.current);
        }
        // Guard against missed seeked events on slow initial range buffers
        seekTimeoutRef.current = window.setTimeout(() => {
          isSeekingRef.current = false;
          seekTimeoutRef.current = null;
        }, 350);
        video.currentTime = targetTime;
      } else {
        hasQueuedSeekRef.current = true;
        queuedTimeRef.current = targetTime;
      }
    };

    const tick = (now: number) => {
      rafIdRef.current = window.requestAnimationFrame(tick);

      const dt = Math.min(0.05, Math.max(0.001, (now - lastTimeRef.current) / 1000));
      lastTimeRef.current = now;

      // Responsive frame-rate-independent exponential lerp across [0, 1]
      const factor = 1 - Math.exp(-20 * dt);
      currentNormalizedXRef.current +=
        (targetNormalizedXRef.current - currentNormalizedXRef.current) * factor;
      const nx = Math.max(0, Math.min(1, currentNormalizedXRef.current));

      // Path A: 60 FPS draw from progressive bidirectional ImageBitmap cache
      if (framesReadyRef.current && framesRef.current.length > 0) {
        const frames = framesRef.current;
        const targetIdx = Math.max(
          0,
          Math.min(frames.length - 1, Math.round(nx * (frames.length - 1)))
        );
        const drawIdx = findNearestDecodedIndex(frames, targetIdx);
        if (drawIdx >= 0 && drawIdx !== lastDrawnFrameRef.current && frames[drawIdx]) {
          const bmp = frames[drawIdx]!;
          drawCoverFrame(bmp, bmp.width, bmp.height);
          lastDrawnFrameRef.current = drawIdx;
        }
        return;
      }

      // Path B: Immediate startup scrubbing via <video> with zero decoder contention
      const video = videoRef.current;
      if (video && video.readyState >= 2 && video.duration && !Number.isNaN(video.duration)) {
        const activeEnd = Math.min(video.duration - 0.04, ACTIVE_RANGE_END_SECONDS);
        const targetTime = Math.max(0, Math.min(activeEnd, nx * activeEnd));
        if (Math.abs(targetTime - video.currentTime) > 0.014) {
          triggerVideoSeek(video, targetTime);
        }
      }
    };

    window.addEventListener('mousemove', handleMouseMove, { passive: true });
    window.addEventListener('touchmove', handleTouchMove, { passive: true });
    rafIdRef.current = window.requestAnimationFrame(tick);

    return () => {
      window.cancelAnimationFrame(rafIdRef.current);
      window.removeEventListener('mousemove', handleMouseMove);
      window.removeEventListener('touchmove', handleTouchMove);
    };
  }, []);

  const handleVideoLoadedData = () => {
    const video = videoRef.current;
    if (!video || !video.duration || Number.isNaN(video.duration)) return;

    const targetWidth = Math.min(video.videoWidth || 1280, 1280);
    const targetHeight = video.videoHeight
      ? Math.round((video.videoHeight / (video.videoWidth || 1280)) * targetWidth)
      : 720;
    decodeDimsRef.current = { w: targetWidth, h: targetHeight };

    const activeEnd = Math.min(video.duration - 0.04, ACTIVE_RANGE_END_SECONDS);
    isSeekingRef.current = true;
    hasQueuedSeekRef.current = false;
    video.currentTime = currentNormalizedXRef.current * activeEnd;

    // Begin progressive background cache decode shortly after initial frame is responsive
    if (warmupTimerRef.current === null) {
      warmupTimerRef.current = window.setTimeout(() => {
        warmupTimerRef.current = null;
        startDecodeRef.current?.();
      }, 250);
    }
  };

  const handleVideoCanPlayThrough = () => {
    if (warmupTimerRef.current !== null) {
      window.clearTimeout(warmupTimerRef.current);
      warmupTimerRef.current = null;
    }
    startDecodeRef.current?.();
  };

  const handleVideoSeeked = () => {
    const video = videoRef.current;
    if (seekTimeoutRef.current !== null) {
      window.clearTimeout(seekTimeoutRef.current);
      seekTimeoutRef.current = null;
    }
    if (!video) {
      isSeekingRef.current = false;
      hasQueuedSeekRef.current = false;
      return;
    }

    // Opportunistically seed progressive bitmap cache from already-decoded live video seeks
    if (
      !framesReadyRef.current &&
      video.duration &&
      !Number.isNaN(video.duration) &&
      framesRef.current.length === SAMPLE_FRAME_COUNT
    ) {
      const activeEnd = Math.min(video.duration - 0.04, ACTIVE_RANGE_END_SECONDS);
      if (activeEnd > 0 && video.currentTime <= activeEnd + 0.02) {
        const slot = Math.max(
          0,
          Math.min(
            SAMPLE_FRAME_COUNT - 1,
            Math.round((video.currentTime / activeEnd) * (SAMPLE_FRAME_COUNT - 1))
          )
        );
        if (!framesRef.current[slot]) {
          const { w, h } = decodeDimsRef.current;
          createImageBitmap(video, {
            resizeWidth: w,
            resizeHeight: h,
            resizeQuality: 'medium',
          })
            .then((bmp) => {
              if (
                !mountedRef.current ||
                framesRef.current.length !== SAMPLE_FRAME_COUNT ||
                framesRef.current[slot]
              ) {
                bmp.close();
                return;
              }
              framesRef.current[slot] = bmp;
              decodedCountRef.current += 1;
            })
            .catch(() => {
              // Non-fatal; background decoder will fill the slot
            });
        }
      }
    }

    if (hasQueuedSeekRef.current) {
      hasQueuedSeekRef.current = false;
      video.currentTime = queuedTimeRef.current;
    } else {
      isSeekingRef.current = false;
    }
  };

  const handleCopySample = async () => {
    try {
      await navigator.clipboard.writeText(SAMPLE_URL);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const heroMediaRef = useRef<HTMLDivElement | null>(null);
  const commandCenterRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const heroEl = heroSectionRef.current;
    const mediaEl = heroMediaRef.current;
    const cmdEl = commandCenterRef.current;
    if (!heroEl || !mediaEl || !cmdEl) return;

    const motionQuery = window.matchMedia?.('(prefers-reduced-motion: reduce)');
    let rafId: number | null = null;

    const clamp01 = (v: number) => (v < 0 ? 0 : v > 1 ? 1 : v);
    const smoothstep = (t: number) => t * t * (3 - 2 * t);

    const applyScrollProgress = () => {
      rafId = null;

      if (motionQuery?.matches) {
        mediaEl.style.opacity = '1';
        mediaEl.style.willChange = 'auto';
        cmdEl.style.opacity = '1';
        cmdEl.style.transform = 'none';
        cmdEl.style.willChange = 'auto';
        return;
      }

      const heroHeight = Math.max(heroEl.offsetHeight || window.innerHeight || 800, 1);
      const scrollY = Math.max(window.scrollY || window.pageYOffset || 0, 0);

      // Hero robot visual fades smoothly from 1 -> 0 across the first 78% of hero height
      const heroProgress = smoothstep(clamp01(scrollY / (heroHeight * 0.78)));
      const heroOpacity = 1 - heroProgress;

      // Command Center reveals smoothly from opacity 0 -> 1 and translateY 40px -> 0px
      const cmdStart = heroHeight * 0.04;
      const cmdSpan = Math.max(heroHeight * 0.71, 1);
      const cmdProgress = smoothstep(clamp01((scrollY - cmdStart) / cmdSpan));
      const cmdTranslateY = (1 - cmdProgress) * 40;

      mediaEl.style.willChange = scrollY > 0 && heroProgress < 1 ? 'opacity' : 'auto';
      mediaEl.style.opacity = heroOpacity.toFixed(4);

      cmdEl.style.willChange = cmdProgress > 0 && cmdProgress < 1 ? 'opacity, transform' : 'auto';
      cmdEl.style.opacity = cmdProgress.toFixed(4);
      cmdEl.style.transform = `translate3d(0, ${cmdTranslateY.toFixed(2)}px, 0)`;
    };

    const scheduleUpdate = () => {
      if (rafId !== null) return;
      rafId = window.requestAnimationFrame(applyScrollProgress);
    };

    // Sync immediately on mount so both top-of-page and restored scroll positions render accurately
    applyScrollProgress();

    window.addEventListener('scroll', scheduleUpdate, { passive: true });
    window.addEventListener('resize', scheduleUpdate, { passive: true });
    motionQuery?.addEventListener?.('change', scheduleUpdate);

    return () => {
      if (rafId !== null) {
        window.cancelAnimationFrame(rafId);
      }
      window.removeEventListener('scroll', scheduleUpdate);
      window.removeEventListener('resize', scheduleUpdate);
      motionQuery?.removeEventListener?.('change', scheduleUpdate);
    };
  }, []);

  const scrollToCommandCenter = () => {
    const el = document.getElementById('command-center');
    if (el) {
      el.scrollIntoView({ behavior: 'smooth' });
    }
  };

  return (
    <div className="w-full bg-[#efece6] text-[#141416] overflow-x-clip">
      {/* Section 1: Full-Screen Robot Hero Stage (Stationary Background) */}
      <section
        ref={heroSectionRef}
        className="relative h-screen w-full bg-[#efece6] text-white flex flex-col justify-end pb-12 md:justify-center md:pb-0 px-5 sm:px-8 md:px-12 overflow-hidden"
        style={{ fontFamily: "'Plus Jakarta Sans', var(--font-body), sans-serif" }}
      >
        {/* Stationary Robot Media Layer */}
        <div ref={heroMediaRef} className="absolute inset-0 z-0">
          <video
            ref={videoRef}
            src={VIDEO_URL}
            crossOrigin="anonymous"
            muted
            playsInline
            preload="auto"
            onLoadedData={handleVideoLoadedData}
            onCanPlayThrough={handleVideoCanPlayThrough}
            onSeeked={handleVideoSeeked}
            className={`w-full h-full object-cover ${canvasActive ? 'hidden' : 'block'}`}
            style={{ objectPosition: '70% center' }}
          />
          <canvas
            ref={canvasRef}
            aria-hidden="true"
            className={`w-full h-full block ${canvasActive ? 'block' : 'hidden'}`}
          />
        </div>

        {/* Hero Text & Action Pills */}
        <div className="max-w-full sm:max-w-[30rem] md:max-w-[27rem] lg:max-w-[34rem] relative z-10">
          <h1
            className="text-white mb-2.5 sm:mb-3 tracking-[-0.025em] font-semibold"
            style={{
              fontFamily: "'Plus Jakarta Sans', var(--font-body), sans-serif",
              fontSize: 'clamp(28px, 3.8vw, 44px)',
              lineHeight: 1.14,
              textShadow: '0 2px 14px rgba(0, 0, 0, 0.28)',
            }}
          >
            {HERO_HEADLINE}
          </h1>

          <p
            className="text-white/95 mb-3 sm:mb-3.5 tracking-[-0.012em] font-medium"
            style={{
              fontFamily: "'Plus Jakarta Sans', var(--font-body), sans-serif",
              fontSize: 'clamp(17px, 1.8vw, 22px)',
              lineHeight: 1.35,
              textShadow: '0 2px 12px rgba(0, 0, 0, 0.28)',
            }}
          >
            {HERO_SUBHEADING}
          </p>

          <p
            className="text-white/90 mb-5 sm:mb-6 max-w-[31rem] font-normal"
            style={{
              fontFamily: "'Plus Jakarta Sans', var(--font-body), sans-serif",
              fontSize: 'clamp(14px, 1.15vw, 16px)',
              lineHeight: 1.55,
              textShadow: '0 1px 10px rgba(0, 0, 0, 0.3)',
            }}
          >
            {HERO_DESCRIPTION}
          </p>

          {/* Existing Action Pill Buttons */}
          <div
            className="flex flex-wrap gap-y-1"
            style={{
              opacity: pillsVisible ? 1 : 0,
              transform: pillsVisible ? 'translateY(0)' : 'translateY(8px)',
              transition: 'opacity 0.4s ease, transform 0.4s ease',
            }}
          >
            {ACTION_PILLS.map((pill) => (
              <Link
                key={pill.label}
                to={pill.to}
                className="inline-flex items-center justify-center bg-white text-black border border-black/10 rounded-full text-[13px] sm:text-[15px] px-4 sm:px-5 py-[0.3em] mx-[0.2em] mb-[0.4em] whitespace-nowrap hover:bg-black hover:text-white transition-colors duration-200"
              >
                {pill.label}
              </Link>
            ))}

            <button
              type="button"
              onClick={scrollToCommandCenter}
              className="inline-flex items-center justify-center bg-white text-black border border-black/10 rounded-full text-[13px] sm:text-[15px] px-4 sm:px-5 py-[0.3em] mx-[0.2em] mb-[0.4em] whitespace-nowrap hover:bg-black hover:text-white transition-colors duration-200 cursor-pointer"
            >
              Open dashboard
            </button>

            <button
              type="button"
              onClick={handleCopySample}
              className="inline-flex items-center justify-center gap-2 sm:gap-3 text-white bg-transparent border border-white rounded-full text-[13px] sm:text-[15px] px-4 sm:px-5 py-[0.3em] mx-[0.2em] mb-[0.4em] whitespace-nowrap hover:bg-white hover:text-black transition-colors duration-200 cursor-pointer"
              title="Copy sample URL to test in scanner"
            >
              <span>
                {copied ? (
                  'Copied sample URL'
                ) : (
                  <>
                    Test URL:{' '}
                    <span className="underline underline-offset-1">{SAMPLE_URL}</span>
                  </>
                )}
              </span>
              <svg
                width="12"
                height="12"
                viewBox="0 0 12 12"
                fill="none"
                xmlns="http://www.w3.org/2000/svg"
                aria-hidden="true"
              >
                <rect x="3.5" y="3.5" width="7" height="7" rx="1" stroke="currentColor" strokeWidth="1.2" />
                <path
                  d="M2 8.5H1.75C1.33579 8.5 1 8.16421 1 7.75V1.75C1 1.33579 1.33579 1 1.75 1H7.75C8.16421 1 8.5 1.33579 8.5 1.75V2"
                  stroke="currentColor"
                  strokeWidth="1.2"
                  strokeLinecap="round"
                />
              </svg>
            </button>
          </div>
        </div>
      </section>

      {/* Section 2: Threatix AI Command Center */}
      <section id="command-center" className="relative z-10 bg-[#efece6] pt-6 pb-8">
        <div ref={commandCenterRef}>
          <Dashboard />
        </div>
      </section>
    </div>
  );
};

export default HeroLanding;
