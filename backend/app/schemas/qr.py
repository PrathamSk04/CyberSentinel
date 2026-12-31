from pydantic import BaseModel, Field, validator

class QRScanRequest(BaseModel):
    image: bytes = Field(..., description="QR code image file (PNG/JPEG/WEBP)")
    content_type: str = Field(..., description="MIME type of the uploaded image")

    @validator("content_type")
    def check_content_type(cls, v):
        if not v.startswith(("image/",)):
            raise ValueError("Only image files are accepted.")
        return v


class QRScanPayload(BaseModel):
    image: bytes
    content_type: str
