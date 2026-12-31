export const GMAIL_REGEX = /^[a-zA-Z0-9._%+-]+@gmail\.com$/;
export const USERNAME_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{2,29}$/;
export const OTP_REGEX = /^\d{6}$/;

export function isValidGmail(email: string): boolean {
  return GMAIL_REGEX.test(email.trim().toLowerCase());
}

export function isValidUsername(username: string): boolean {
  return USERNAME_REGEX.test(username.trim());
}

export interface PasswordChecks {
  length: boolean;
  upper: boolean;
  lower: boolean;
  digit: boolean;
  special: boolean;
}

export function checkPassword(password: string): PasswordChecks {
  return {
    length: password.length >= 8 && password.length <= 64,
    upper: /[A-Z]/.test(password),
    lower: /[a-z]/.test(password),
    digit: /\d/.test(password),
    special: /[!@#$%^&*()_\-+=[\]{};:'",.<>?/\\|`~]/.test(password),
  };
}

export function isPasswordValid(password: string): boolean {
  const c = checkPassword(password);
  return c.length && c.upper && c.lower && c.digit && c.special;
}
