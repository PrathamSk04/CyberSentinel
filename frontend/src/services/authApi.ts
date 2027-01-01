
import { api, clearCsrfToken, setCsrfToken } from "./api";

import type {
  AuthSuccessResponse,
  GoogleAuthChallengeResponse,
  LanguageCode,
  MessageResponse,
  OtpPendingResponse,
  RegisterPayload,
  UserPublic,
  VerifyResetOtpResponse,
} from "../types/auth";

export async function registerAccount(
  payload: RegisterPayload
): Promise<OtpPendingResponse> {
  const { data } = await api.post<OtpPendingResponse>("/auth/register", payload);
  return data;
}

export async function verifyRegistrationOtp(
  email: string,
  otp: string
): Promise<MessageResponse> {
  const { data } = await api.post<MessageResponse>(
    "/auth/verify-registration-otp",
    {
      email,
      otp,
    }
  );

  return data;
}

export async function loginAccount(
  email: string,
  password: string
): Promise<AuthSuccessResponse> {
  const { data } = await api.post<AuthSuccessResponse>("/auth/login", {
    email,
    password,
  });

  setCsrfToken(data.csrf_token);

  return data;
}

export async function startGoogleAuth(
  idToken: string,
  preferredLanguage: LanguageCode = "en"
): Promise<GoogleAuthChallengeResponse> {
  const { data } = await api.post<GoogleAuthChallengeResponse>("/auth/google", {
    id_token: idToken,
    preferred_language: preferredLanguage,
  });

  return data;
}

export async function verifyGoogleOtp(payload: {
  challenge_id: string;
  otp: string;
  username?: string;
}): Promise<AuthSuccessResponse> {
  const { data } = await api.post<AuthSuccessResponse>(
    "/auth/verify-google-otp",
    payload
  );

  setCsrfToken(data.csrf_token);

  return data;
}

export async function resendOtp(payload: {
  purpose: "registration" | "google_otp" | "password_reset";
  email?: string;
  challenge_id?: string;
  preferred_language?: LanguageCode;
}): Promise<OtpPendingResponse> {
  const { data } = await api.post<OtpPendingResponse>(
    "/auth/resend-otp",
    payload
  );

  return data;
}

export async function forgotPassword(
  email: string,
  preferredLanguage: LanguageCode = "en"
): Promise<OtpPendingResponse> {
  const { data } = await api.post<OtpPendingResponse>("/auth/forgot-password", {
    email,
    preferred_language: preferredLanguage,
  });

  return data;
}

export async function verifyResetOtp(
  email: string,
  otp: string
): Promise<VerifyResetOtpResponse> {
  const { data } = await api.post<VerifyResetOtpResponse>(
    "/auth/verify-reset-otp",
    {
      email,
      otp,
    }
  );

  return data;
}

export async function resetPassword(payload: {
  reset_token: string;
  new_password: string;
  confirm_password: string;
}): Promise<MessageResponse> {
  const { data } = await api.post<MessageResponse>(
    "/auth/reset-password",
    payload
  );

  clearCsrfToken();

  return data;
}

export async function logoutAccount(): Promise<MessageResponse> {
  const { data } = await api.post<MessageResponse>("/auth/logout");

  clearCsrfToken();

  return data;
}

export async function fetchCurrentUser(): Promise<UserPublic> {
  const { data } = await api.get<UserPublic>("/auth/me");
  return data;
}

export async function updateLanguagePreference(
  preferred_language: LanguageCode
): Promise<UserPublic> {
  const { data } = await api.patch<UserPublic>("/profile/language", {
    preferred_language,
  });

  return data;
}
