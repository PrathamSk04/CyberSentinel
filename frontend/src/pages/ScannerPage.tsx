
import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  Camera,
  CameraOff,
  Link2,
  Loader2,
  Mail,
  QrCode,
  ShieldCheck,
  Sparkles,
  ScanLine,
  CheckCircle2,
  RotateCcw,
} from "lucide-react";

import { RiskResultCard } from "../components/scanner/RiskResultCard";
import { useAuth } from "../contexts/AuthContext";
import { normalizeLanguage, translations } from "../i18n/translations";
import { extractApiError } from "../services/api";
import { scanMessageApi, scanQrApi, scanUrlApi } from "../services/scanApi";
import type { ScanResultResponse } from "../types/scan";

type ScannerTab = "message" | "url" | "qr";

interface BarcodeDetection {
  rawValue: string;
}

interface BarcodeDetectorInstance {
  detect(source: HTMLCanvasElement): Promise<BarcodeDetection[]>;
}

interface BarcodeDetectorConstructor {
  new(options?: { formats?: string[] }): BarcodeDetectorInstance;
}

const SAMPLE_MESSAGES = [
  {
    subject: "URGENT: Your SBI KYC Will Be Blocked Today",
    sender: "SBI Support Team <sbi.kyc.alert.help@gmail.com>",
    message:
      "Final warning: Your SBI bank account will be suspended within 30 minutes because your KYC is expired. Click here to update your PAN card and share your OTP to verify immediately: http://sbi-kyc-update-example.invalid/login",
  },
  {
    subject: "Congratulations! Prize Winner Notification",
    sender: "lucky-rewards@yahoo.com",
    message:
      "Congratulations! You have won ₹25,00,000 in our lucky draw. Pay a small processing fee of ₹1,500 via UPI and tap here to claim your prize today only.",
  },
  {
    subject: "Team standup notes",
    sender: "colleague@company.example",
    message:
      "Hi, sharing the updated schedule for tomorrow's project review meeting at 11:00 AM. Let me know if you want to move any agenda items.",
  },
];

const SAMPLE_URLS = [
  "http://sbi.co.in.kyc-verify-account.xyz/login?otp=required",
  "https://paypa1-security-check.example/update/account",
  "https://www.google.com/search?q=cybersecurity+awareness",
];

// The square frame occupies 55% of the width of a 4:3 camera preview.
// Its equivalent crop is approximately 73.33% of the source video height.
const QR_FRAME_RATIO = 0.7333333333;

export function ScannerPage() {
  const { user } = useAuth();
  const t = translations[normalizeLanguage(user?.preferred_language)];

  const [tab, setTab] = useState<ScannerTab>("message");
  const [subject, setSubject] = useState("");
  const [sender, setSender] = useState("");
  const [message, setMessage] = useState("");
  const [urlInput, setUrlInput] = useState("");
  const [msgSampleIdx, setMsgSampleIdx] = useState(0);
  const [urlSampleIdx, setUrlSampleIdx] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResultResponse | null>(null);

  const [qrFile, setQrFile] = useState<File | null>(null);
  const [loadingQr, setLoadingQr] = useState(false);
  const [errorQr, setErrorQr] = useState<string | null>(null);
  const [resultQr, setResultQr] = useState<ScanResultResponse | null>(null);

  // Webcam state
  const videoRef = useRef<HTMLVideoElement>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const scanInProgressRef = useRef(false);
  const autoScanPausedRef = useRef(false);

  const [cameraActive, setCameraActive] = useState(false);
  const [autoDetectionSupported, setAutoDetectionSupported] =
    useState(false);
  const [qrScanStatus, setQrScanStatus] = useState(
    "Start your camera to begin scanning."
  );

  // Stop webcam and release camera resources.
  const stopCamera = () => {
    streamRef.current?.getTracks().forEach((track) => track.stop());
    streamRef.current = null;

    if (videoRef.current) {
      videoRef.current.pause();
      videoRef.current.srcObject = null;
    }

    autoScanPausedRef.current = true;
    setCameraActive(false);
    setAutoDetectionSupported(false);
    setQrScanStatus("Camera stopped.");
  };

  // Release camera resources when component unmounts.
  useEffect(() => {
    return () => {
      streamRef.current?.getTracks().forEach((track) => track.stop());
      streamRef.current = null;
    };
  }, []);

  // Attach camera stream after the video element renders.
  useEffect(() => {
    if (!cameraActive || !streamRef.current || !videoRef.current) {
      return;
    }

    const video = videoRef.current;
    video.srcObject = streamRef.current;

    video.play().catch(() => {
      setErrorQr("Camera preview failed. Please restart the camera.");
    });
  }, [cameraActive]);

  // Create a canvas containing only the square scanning area.
  const getCroppedCameraFrame = (): HTMLCanvasElement => {
    const video = videoRef.current;

    if (
      !video ||
      !video.videoWidth ||
      !video.videoHeight ||
      video.readyState < HTMLMediaElement.HAVE_CURRENT_DATA
    ) {
      throw new Error(
        "Camera is not ready. Please wait for the video preview."
      );
    }

    const side = Math.floor(
      Math.min(
        video.videoWidth,
        video.videoHeight * QR_FRAME_RATIO
      )
    );

    const sourceX = Math.floor((video.videoWidth - side) / 2);
    const sourceY = Math.floor((video.videoHeight - side) / 2);

    const canvas = document.createElement("canvas");
    canvas.width = side;
    canvas.height = side;

    const context = canvas.getContext("2d");

    if (!context) {
      throw new Error("Could not capture the camera image.");
    }

    context.drawImage(
      video,
      sourceX,
      sourceY,
      side,
      side,
      0,
      0,
      side,
      side
    );

    return canvas;
  };

  // Send a cropped QR frame to the existing backend.
  const scanCapturedCanvas = async (
    canvas: HTMLCanvasElement
  ) => {
    if (scanInProgressRef.current) return;

    scanInProgressRef.current = true;
    autoScanPausedRef.current = true;

    setLoadingQr(true);
    setErrorQr(null);
    setResultQr(null);
    setQrScanStatus("QR detected. Analyzing its security...");

    try {
      const blob = await new Promise<Blob | null>((resolve) => {
        canvas.toBlob(resolve, "image/png");
      });

      if (!blob) {
        throw new Error("Could not create the captured image.");
      }

      const capturedFile = new File(
        [blob],
        `webcam-qr-${Date.now()}.png`,
        { type: "image/png" }
      );

      const data = await scanQrApi(capturedFile);

      setResultQr(data);
      setQrScanStatus("QR scan completed successfully.");
    } catch (err) {
      setErrorQr(
        extractApiError(
          err,
          "Failed to scan the captured QR code. Please try again."
        )
      );
      setQrScanStatus("Scan failed. You can try scanning again.");
    } finally {
      scanInProgressRef.current = false;
      setLoadingQr(false);
    }
  };

  // Start webcam.
  const startCamera = async () => {
    setErrorQr(null);
    setResultQr(null);
    setQrFile(null);

    if (!navigator.mediaDevices?.getUserMedia) {
      setErrorQr(
        "Camera access is unavailable. Use HTTPS or localhost and a supported browser."
      );
      return;
    }

    try {
      stopCamera();

      autoScanPausedRef.current = false;

      const stream = await navigator.mediaDevices.getUserMedia({
        video: {
          facingMode: { ideal: "environment" },
          width: { ideal: 1280 },
          height: { ideal: 720 },
        },
        audio: false,
      });

      streamRef.current = stream;

      setQrScanStatus("Position a QR code inside the square frame.");
      setCameraActive(true);
    } catch (err) {
      autoScanPausedRef.current = true;

      setErrorQr(
        err instanceof Error && err.name === "NotAllowedError"
          ? "Camera permission was denied. Allow camera access in your browser settings."
          : `Could not start camera: ${err instanceof Error ? err.message : "Unknown error"
          }`
      );
    }
  };

  // Automatic QR detection inside the square frame.
  useEffect(() => {
    if (!cameraActive) return;

    const video = videoRef.current;
    if (!video) return;

    const Detector = (
      window as Window & {
        BarcodeDetector?: BarcodeDetectorConstructor;
      }
    ).BarcodeDetector;

    if (!Detector) {
      setAutoDetectionSupported(false);
      setQrScanStatus(
        "Automatic detection is unavailable in this browser. Use Scan QR in Frame."
      );
      return;
    }

    let cancelled = false;
    let animationFrame = 0;
    let lastDetectionTime = 0;

    let detector: BarcodeDetectorInstance;

    try {
      detector = new Detector({ formats: ["qr_code"] });
      setAutoDetectionSupported(true);
      setQrScanStatus("Looking for a QR code inside the square frame...");
    } catch {
      setAutoDetectionSupported(false);
      setQrScanStatus(
        "Automatic detection is unavailable. Use the manual scan button."
      );
      return;
    }

    const detectQr = async () => {
      if (cancelled) return;

      if (
        video.readyState >= HTMLMediaElement.HAVE_CURRENT_DATA &&
        !scanInProgressRef.current &&
        !autoScanPausedRef.current &&
        Date.now() - lastDetectionTime >= 300
      ) {
        lastDetectionTime = Date.now();

        try {
          const croppedCanvas = getCroppedCameraFrame();
          const detectedCodes = await detector.detect(croppedCanvas);

          if (
            !cancelled &&
            !autoScanPausedRef.current &&
            !scanInProgressRef.current &&
            detectedCodes.length > 0 &&
            detectedCodes[0].rawValue.trim()
          ) {
            autoScanPausedRef.current = true;
            setQrScanStatus(
              "QR code found inside the frame. Starting automatic scan..."
            );

            await scanCapturedCanvas(croppedCanvas);
          }
        } catch {
          // Ignore individual frame detection failures.
          // The next camera frame will be checked.
        }
      }

      if (!cancelled) {
        animationFrame = requestAnimationFrame(detectQr);
      }
    };

    animationFrame = requestAnimationFrame(detectQr);

    return () => {
      cancelled = true;
      cancelAnimationFrame(animationFrame);
    };
  }, [cameraActive]);

  // Manual scan using the same square frame.
  const captureAndScan = async () => {
    if (scanInProgressRef.current) return;

    try {
      setErrorQr(null);
      setResultQr(null);

      const croppedCanvas = getCroppedCameraFrame();

      await scanCapturedCanvas(croppedCanvas);
    } catch (err) {
      setErrorQr(
        err instanceof Error
          ? err.message
          : "Could not capture the camera image."
      );
    }
  };

  // Resume automatic scanning for another QR.
  const scanAnotherQr = () => {
    setErrorQr(null);
    setResultQr(null);
    autoScanPausedRef.current = false;
    setQrScanStatus("Looking for another QR code inside the frame...");
  };

  const switchTab = (next: ScannerTab) => {
    if (next !== "qr") {
      stopCamera();
    }

    setTab(next);
    setError(null);
    setResult(null);
  };

  const handleTryMessageExample = () => {
    const sample = SAMPLE_MESSAGES[
      msgSampleIdx % SAMPLE_MESSAGES.length
    ];

    setSubject(sample.subject);
    setSender(sample.sender);
    setMessage(sample.message);
    setMsgSampleIdx((i) => i + 1);
    setError(null);
  };

  const handleTryUrlExample = () => {
    setUrlInput(SAMPLE_URLS[urlSampleIdx % SAMPLE_URLS.length]);
    setUrlSampleIdx((i) => i + 1);
    setError(null);
  };

  // Message scanning.
  const handleMessageSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!message.trim()) {
      setError("Please paste a message or email to analyze.");
      return;
    }

    setLoading(true);

    try {
      const data = await scanMessageApi({
        message: message.trim(),
        subject: subject.trim() || undefined,
        sender: sender.trim() || undefined,
      });

      setResult(data);
    } catch (err) {
      setError(
        extractApiError(err, "Failed to analyze message. Please try again.")
      );
    } finally {
      setLoading(false);
    }
  };

  // URL scanning.
  const handleUrlSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!urlInput.trim()) {
      setError("Please enter a URL to analyze.");
      return;
    }

    setLoading(true);

    try {
      const data = await scanUrlApi(urlInput.trim());
      setResult(data);
    } catch (err) {
      setError(
        extractApiError(
          err,
          "Failed to analyze URL. Check its format and try again."
        )
      );
    } finally {
      setLoading(false);
    }
  };

  // QR image upload scanning.
  const handleQrSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorQr(null);

    if (!qrFile) {
      setErrorQr("Please select a QR code image file.");
      return;
    }

    setLoadingQr(true);
    setResultQr(null);

    try {
      const data = await scanQrApi(qrFile);
      setResultQr(data);
    } catch (err) {
      setErrorQr(
        extractApiError(err, "Failed to scan QR code. Please try again.")
      );
    } finally {
      setLoadingQr(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-white tracking-tight">
          {t.scanner.title}
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          {t.scanner.subtitle}
        </p>
      </div>

      {/* Scanner Tabs */}
      <div className="inline-flex flex-wrap gap-1 rounded-xl border border-navy-600/70 bg-navy-900/80 p-1">
        <button
          type="button"
          onClick={() => switchTab("message")}
          className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition-colors ${tab === "message"
              ? "bg-cyber-cyan/15 text-cyber-cyan border border-cyber-cyan/30"
              : "text-slate-400 hover:text-white border border-transparent"
            }`}
        >
          <Mail className="h-4 w-4" />
          {t.scanner.tabMessage}
        </button>

        <button
          type="button"
          onClick={() => switchTab("url")}
          className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition-colors ${tab === "url"
              ? "bg-cyber-cyan/15 text-cyber-cyan border border-cyber-cyan/30"
              : "text-slate-400 hover:text-white border border-transparent"
            }`}
        >
          <Link2 className="h-4 w-4" />
          {t.scanner.tabUrl}
        </button>

        <button
          type="button"
          onClick={() => switchTab("qr")}
          className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition-colors ${tab === "qr"
              ? "bg-cyber-cyan/15 text-cyber-cyan border border-cyber-cyan/30"
              : "text-slate-400 hover:text-white border border-transparent"
            }`}
        >
          <QrCode className="h-4 w-4" />
          {t.scanner.tabQr}
        </button>
      </div>

      {/* Message Scanner */}
      {tab === "message" && (
        <div className="space-y-6">
          <form
            onSubmit={handleMessageSubmit}
            className="cs-card p-5 sm:p-6 space-y-4"
          >
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <p className="text-xs text-slate-400">
                Paste an SMS, WhatsApp forward, or email below. Embedded links
                are analyzed statically too.
              </p>

              <button
                type="button"
                onClick={handleTryMessageExample}
                className="inline-flex items-center gap-1.5 self-start sm:self-auto rounded-lg border border-cyber-blue/40 bg-cyber-blue/10 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyber-blue/20 transition-colors"
              >
                <Sparkles className="h-3.5 w-3.5" />
                Try an example
              </button>
            </div>

            {error && (
              <div className="rounded-lg border border-risk-scam/40 bg-risk-scam/10 px-3.5 py-2.5 text-sm text-red-200">
                {error}
              </div>
            )}

            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label
                  className="block text-xs font-medium text-slate-300 mb-1"
                  htmlFor="scan-sender"
                >
                  Sender (optional)
                </label>
                <input
                  id="scan-sender"
                  type="text"
                  maxLength={300}
                  value={sender}
                  onChange={(e) => setSender(e.target.value)}
                  placeholder="e.g. Bank Alert <alert@gmail.com>"
                  className="w-full rounded-lg border border-navy-600 bg-navy-900 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-cyber-cyan focus:outline-none"
                />
              </div>

              <div>
                <label
                  className="block text-xs font-medium text-slate-300 mb-1"
                  htmlFor="scan-subject"
                >
                  Email Subject (optional)
                </label>
                <input
                  id="scan-subject"
                  type="text"
                  maxLength={300}
                  value={subject}
                  onChange={(e) => setSubject(e.target.value)}
                  placeholder="e.g. Action required: Account suspended"
                  className="w-full rounded-lg border border-navy-600 bg-navy-900 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-cyber-cyan focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label
                className="block text-xs font-medium text-slate-300 mb-1"
                htmlFor="scan-message"
              >
                Message or Email Content *
              </label>
              <textarea
                id="scan-message"
                required
                rows={6}
                maxLength={15000}
                value={message}
                onChange={(e) => setMessage(e.target.value)}
                placeholder="Paste the suspicious SMS, message, or email text here..."
                className="w-full rounded-lg border border-navy-600 bg-navy-900 px-3 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyber-cyan focus:outline-none resize-y"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <span className="inline-flex items-center gap-1.5 text-xs text-slate-500">
                <ShieldCheck className="h-4 w-4 text-cyber-cyan" />
                CyberSentinel never clicks or visits links found inside messages.
              </span>

              <div className="flex items-center gap-2">
                {(message || subject || sender || result) && (
                  <button
                    type="button"
                    onClick={() => {
                      setMessage("");
                      setSubject("");
                      setSender("");
                      setResult(null);
                      setError(null);
                    }}
                    className="rounded-lg border border-navy-600 px-3.5 py-2 text-xs text-slate-300 hover:bg-navy-700"
                  >
                    Clear
                  </button>
                )}

                <button
                  type="submit"
                  disabled={loading}
                  className="inline-flex items-center gap-2 rounded-lg bg-cyber-cyan px-5 py-2 text-sm font-semibold text-navy-950 hover:bg-cyan-300 disabled:opacity-50 transition-colors"
                >
                  {loading && <Loader2 className="h-4 w-4 animate-spin" />}
                  Check Message
                </button>
              </div>
            </div>
          </form>

          {result && <RiskResultCard result={result} />}
        </div>
      )}

      {/* URL Scanner */}
      {tab === "url" && (
        <div className="space-y-6">
          <form
            onSubmit={handleUrlSubmit}
            className="cs-card p-5 sm:p-6 space-y-4"
          >
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <p className="text-xs text-slate-400">
                Paste a link to inspect its structure locally (supports
                defanged links like{" "}
                <code className="text-slate-300">
                  hxxps://example[.]com
                </code>
                ).
              </p>

              <button
                type="button"
                onClick={handleTryUrlExample}
                className="inline-flex items-center gap-1.5 self-start sm:self-auto rounded-lg border border-cyber-blue/40 bg-cyber-blue/10 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyber-blue/20 transition-colors"
              >
                <Sparkles className="h-3.5 w-3.5" />
                Try an example
              </button>
            </div>

            {error && (
              <div className="rounded-lg border border-risk-scam/40 bg-risk-scam/10 px-3.5 py-2.5 text-sm text-red-200">
                {error}
              </div>
            )}

            <div>
              <label
                className="block text-xs font-medium text-slate-300 mb-1"
                htmlFor="scan-url"
              >
                URL to Inspect *
              </label>
              <input
                id="scan-url"
                type="text"
                required
                maxLength={2048}
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://example.com/path"
                className="w-full rounded-lg border border-navy-600 bg-navy-900 px-3 py-2.5 font-mono text-sm text-white placeholder-slate-500 focus:border-cyber-cyan focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <span className="inline-flex items-center gap-1.5 text-xs text-slate-500">
                <ShieldCheck className="h-4 w-4 text-cyber-cyan" />
                100% local static analysis — never visits, resolves, or follows
                redirects.
              </span>

              <div className="flex items-center gap-2">
                {(urlInput || result) && (
                  <button
                    type="button"
                    onClick={() => {
                      setUrlInput("");
                      setResult(null);
                      setError(null);
                    }}
                    className="rounded-lg border border-navy-600 px-3.5 py-2 text-xs text-slate-300 hover:bg-navy-700"
                  >
                    Clear
                  </button>
                )}

                <button
                  type="submit"
                  disabled={loading}
                  className="inline-flex items-center gap-2 rounded-lg bg-cyber-cyan px-5 py-2 text-sm font-semibold text-navy-950 hover:bg-cyan-300 disabled:opacity-50 transition-colors"
                >
                  {loading && <Loader2 className="h-4 w-4 animate-spin" />}
                  Check Link
                </button>
              </div>
            </div>
          </form>

          {result && <RiskResultCard result={result} />}
        </div>
      )}

      {/* QR Scanner */}
      {tab === "qr" && (
        <div className="space-y-4">
          {/* Webcam Scanner */}
          <div className="cs-card p-4 sm:p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-white flex items-center gap-2">
                  <Camera className="h-5 w-5 text-cyber-cyan" />
                  Live Webcam QR Scanner
                </h2>
                <p className="mt-1 text-xs text-slate-400">
                  Align your QR code inside the square scanning area.
                </p>
              </div>

              {cameraActive && (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs text-emerald-300">
                  <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
                  Camera live
                </span>
              )}
            </div>

            {/* Camera Preview and Square Frame */}
            <div className="relative mx-auto w-full max-w-2xl overflow-hidden rounded-xl border border-navy-600 bg-black aspect-[4/3]">
              {cameraActive ? (
                <>
                  <video
                    ref={videoRef}
                    autoPlay
                    muted
                    playsInline
                    onLoadedMetadata={(e) => {
                      e.currentTarget.play().catch(() => {
                        setErrorQr("Unable to play the camera preview.");
                      });
                    }}
                    className="absolute inset-0 h-full w-full object-cover"
                  />

                  {/* Dark overlay outside the scanning area */}
                  <div className="pointer-events-none absolute inset-0">
                    <div className="absolute inset-0 bg-black/45" />

                    {/* Transparent square scanning window */}
                    <div
                      className="absolute left-1/2 top-1/2 aspect-square w-[55%] -translate-x-1/2 -translate-y-1/2 border border-cyber-cyan/80"
                      style={{
                        boxShadow:
                          "0 0 0 999px rgba(0,0,0,0.45)",
                        background: "transparent",
                      }}
                    >
                      {/* Corner guides */}
                      <span className="absolute -left-px -top-px h-8 w-8 border-l-[4px] border-t-[4px] border-cyber-cyan rounded-tl-md" />
                      <span className="absolute -right-px -top-px h-8 w-8 border-r-[4px] border-t-[4px] border-cyber-cyan rounded-tr-md" />
                      <span className="absolute -bottom-px -left-px h-8 w-8 border-b-[4px] border-l-[4px] border-cyber-cyan rounded-bl-md" />
                      <span className="absolute -bottom-px -right-px h-8 w-8 border-b-[4px] border-r-[4px] border-cyber-cyan rounded-br-md" />

                      {/* Scanning line */}
                      {!loadingQr && !resultQr && (
                        <div className="absolute left-2 right-2 top-1/2 h-[2px] bg-cyber-cyan shadow-[0_0_12px_2px_rgba(34,211,238,0.7)] animate-pulse" />
                      )}

                      {loadingQr && (
                        <div className="absolute inset-0 flex items-center justify-center bg-black/30">
                          <Loader2 className="h-9 w-9 animate-spin text-cyber-cyan" />
                        </div>
                      )}

                      {resultQr && (
                        <div className="absolute inset-0 flex items-center justify-center bg-emerald-950/50">
                          <CheckCircle2 className="h-12 w-12 text-emerald-400" />
                        </div>
                      )}
                    </div>

                    <div className="absolute bottom-3 left-0 right-0 text-center">
                      <span className="rounded-full bg-black/70 px-3 py-1 text-[11px] text-white">
                        Place the complete QR code inside the frame
                      </span>
                    </div>
                  </div>
                </>
              ) : (
                <div className="absolute inset-0 flex flex-col items-center justify-center gap-3 text-slate-500">
                  <CameraOff className="h-12 w-12" />
                  <p className="text-sm">Camera is currently off</p>
                  <p className="text-xs text-slate-600">
                    Start the camera to scan a QR code.
                  </p>
                </div>
              )}
            </div>

            {/* Scan status */}
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-navy-600 bg-navy-900/70 px-3 py-2.5">
              <div className="flex items-center gap-2 text-xs text-slate-300">
                {loadingQr ? (
                  <Loader2 className="h-4 w-4 animate-spin text-cyber-cyan" />
                ) : resultQr ? (
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                ) : (
                  <ScanLine className="h-4 w-4 text-cyber-cyan" />
                )}
                <span>{qrScanStatus}</span>
              </div>

              {cameraActive && autoDetectionSupported && (
                <span className="text-[10px] font-medium text-emerald-400">
                  AUTO DETECTION ON
                </span>
              )}
            </div>

            {errorQr && (
              <div className="rounded-lg border border-risk-scam/40 bg-risk-scam/10 px-3.5 py-2.5 text-sm text-red-200">
                {errorQr}
              </div>
            )}

            {/* Camera controls */}
            <div className="flex flex-wrap gap-2">
              {!cameraActive ? (
                <button
                  type="button"
                  onClick={startCamera}
                  className="inline-flex items-center gap-2 rounded-lg bg-cyber-cyan px-5 py-2.5 text-sm font-semibold text-navy-950 hover:bg-cyan-300 transition-colors"
                >
                  <Camera className="h-4 w-4" />
                  Start Camera
                </button>
              ) : (
                <>
                  <button
                    type="button"
                    onClick={captureAndScan}
                    disabled={loadingQr}
                    className="inline-flex items-center gap-2 rounded-lg bg-cyber-cyan px-5 py-2.5 text-sm font-semibold text-navy-950 hover:bg-cyan-300 disabled:opacity-50 transition-colors"
                  >
                    {loadingQr ? (
                      <Loader2 className="h-4 w-4 animate-spin" />
                    ) : (
                      <QrCode className="h-4 w-4" />
                    )}
                    Scan QR in Frame
                  </button>

                  {resultQr && (
                    <button
                      type="button"
                      onClick={scanAnotherQr}
                      className="inline-flex items-center gap-2 rounded-lg border border-cyber-cyan/40 px-4 py-2.5 text-sm text-cyber-cyan hover:bg-cyber-cyan/10"
                    >
                      <RotateCcw className="h-4 w-4" />
                      Scan Another QR
                    </button>
                  )}

                  <button
                    type="button"
                    onClick={stopCamera}
                    className="inline-flex items-center gap-2 rounded-lg border border-navy-600 px-4 py-2.5 text-sm text-slate-300 hover:bg-navy-700"
                  >
                    <CameraOff className="h-4 w-4" />
                    Stop Camera
                  </button>
                </>
              )}
            </div>
          </div>

          {/* QR result directly below webcam */}
          {resultQr && (
            <div className="space-y-3">
              <div className="flex items-center gap-2 text-sm font-medium text-emerald-300">
                <CheckCircle2 className="h-4 w-4" />
                QR analysis completed
              </div>
              <RiskResultCard result={resultQr} />
            </div>
          )}

          {/* QR Image Upload */}
          <form
            onSubmit={handleQrSubmit}
            className="cs-card p-5 sm:p-6 space-y-4"
          >
            <div>
              <h2 className="text-base font-semibold text-white">
                Upload QR Image
              </h2>
              <p className="mt-1 text-xs text-slate-400">
                Alternatively, upload a QR code image (PNG, JPEG, or WebP).
              </p>
            </div>

            <div>
              <label
                className="block text-xs font-medium text-slate-300 mb-2"
                htmlFor="scan-qr-file"
              >
                QR Code Image
              </label>

              <input
                id="scan-qr-file"
                type="file"
                accept="image/png, image/jpeg, image/webp"
                className="w-full rounded-lg border border-navy-600 bg-navy-900 px-3 py-2 text-sm text-white file:mr-3 file:rounded-md file:border-0 file:bg-cyber-cyan/15 file:px-3 file:py-1 file:text-xs file:font-medium file:text-cyber-cyan hover:file:bg-cyber-cyan/25 focus:border-cyber-cyan focus:outline-none"
                onChange={(e) => {
                  setQrFile(e.target.files?.[0] ?? null);
                  setErrorQr(null);
                }}
              />

              {qrFile && (
                <div className="mt-2 text-xs text-slate-400">
                  Selected:{" "}
                  <span className="font-mono text-slate-200">
                    {qrFile.name}
                  </span>
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <span className="inline-flex items-center gap-1.5 text-xs text-slate-500">
                <ShieldCheck className="h-4 w-4 text-cyber-cyan" />
                Images are not permanently stored by the scanner.
              </span>

              <div className="flex items-center gap-2">
                {(qrFile || resultQr) && (
                  <button
                    type="button"
                    onClick={() => {
                      setQrFile(null);
                      setResultQr(null);
                      setErrorQr(null);
                    }}
                    className="rounded-lg border border-navy-600 px-3.5 py-2 text-xs text-slate-300 hover:bg-navy-700"
                  >
                    Clear
                  </button>
                )}

                <button
                  type="submit"
                  disabled={loadingQr}
                  className="inline-flex items-center gap-2 rounded-lg bg-cyber-cyan px-5 py-2 text-sm font-semibold text-navy-950 hover:bg-cyan-300 disabled:opacity-50"
                >
                  {loadingQr && <Loader2 className="h-4 w-4 animate-spin" />}
                  Scan QR Image
                </button>
              </div>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
