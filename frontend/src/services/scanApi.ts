import { api } from "./api";
import type { MessageScanPayload, ScanResultResponse } from "../types/scan";

export async function scanMessageApi(
  payload: MessageScanPayload
): Promise<ScanResultResponse> {
  const { data } = await api.post<ScanResultResponse>("/scan/message", payload);
  return data;
}

export async function scanUrlApi(url: string): Promise<ScanResultResponse> {
  const { data } = await api.post<ScanResultResponse>("/scan/url", { url });
  return data;
}

export async function scanQrApi(file: File): Promise<ScanResultResponse> {
  const formData = new FormData();
  formData.append("file", file);
  const { data } = await api.post<ScanResultResponse>("/scan/qr", formData, {
    headers: {
      "Content-Type": "multipart/form-data",
    },
  });
  return data;
}
