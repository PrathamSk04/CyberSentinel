
export type LanguageCode = "en" | "hi" | "mr";

export interface UserPublic {
  id: string;
  full_name: string;
  username: string;
  email: string;
  role: string;
  is_verified: boolean;
  preferred_language: LanguageCode;
  has_password: boolean;
  has_google: boolean;
  scan_retention_days: number;
  created_at: string;
}

export interface OtpPendingResponse {
  message: string;
  masked_email: string;
  expires_in_seconds: number;
  resend_cooldown_seconds: number;
}

export interface GoogleAuthChallengeResponse {
  message: string;
  challenge_id: string;
  masked_email: string;
  needs_username: boolean;
  suggested_full_name?: string | null;
  expires_in_seconds: number;
  resend_cooldown_seconds: number;
}

export interface AuthSuccessResponse {
  message: string;
  user: UserPublic;
  csrf_token: string;
}

export interface VerifyResetOtpResponse {
  message: string;
  reset_token: string;
  expires_in_seconds: number;
}

export interface MessageResponse {
  message: string;
}

export interface RegisterPayload {
  full_name: string;
  username: string;
  email: string;
  password: string;
  confirm_password: string;
  preferred_language: LanguageCode;
}
