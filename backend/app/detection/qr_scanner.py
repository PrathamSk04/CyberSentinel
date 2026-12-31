from dataclasses import asdict
import logging
import io
import cv2
import numpy as np
import zxingcpp
from PIL import Image
from fastapi import UploadFile, HTTPException, status
from app.detection.risk_contract import EvidenceItem, UnifiedScanResult, RISK_LABELS, classify_risk_score
from app.detection.url_detector import analyze_url

logger = logging.getLogger("cybersentinel.qr")

MAX_DIMENSION = 4000

def decode_qr_image(image_bytes: bytes) -> tuple[str, str]:
    """Decode QR code locally in-memory. Returns (decoded_text, content_type)."""
    try:
        # Load image into PIL to check dimensions/format before OpenCV
        with Image.open(io.BytesIO(image_bytes)) as img:
            if img.width > MAX_DIMENSION or img.height > MAX_DIMENSION:
                raise HTTPException(status_code=400, detail="Image dimensions too large.")
            img_format = img.format
            # Convert to numpy array for OpenCV
            img_array = np.array(img.convert("RGB"))
            
        # Try zxing-cpp first (more robust)
        results = zxingcpp.read_barcodes(img_array)
        if results:
            return results[0].text, "url" if "http" in results[0].text.lower() else "text"
        
        # Fallback to OpenCV
        detector = cv2.QRCodeDetector()
        data, _, _ = detector.detectAndDecode(img_array)
        if data:
            return data, "url" if "http" in data.lower() else "text"

        raise HTTPException(status_code=400, detail="No QR code detected.")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"QR decode error: {e}")
        raise HTTPException(status_code=400, detail="Invalid or unsupported QR image.")

def scan_qr_code(image_bytes: bytes) -> UnifiedScanResult:
    content, content_type = decode_qr_image(image_bytes)
    
    if content_type == "url":
        # Pass URL to existing static URL detector
        result, comp = analyze_url(content)
        result.scan_type = "qr"
        result.url_components = asdict(comp)
        return result
    
    # Text-based QR
    return UnifiedScanResult(
        scan_type="qr",
        risk_score=0,
        risk_level="no_strong_warning_signs",
        risk_label=RISK_LABELS["no_strong_warning_signs"],
        summary=f"QR Code decoded successfully: {content[:50]}...",
        evidence=[],
        recommendations=["QR content is plain text. Always verify the source before acting."]
    )
