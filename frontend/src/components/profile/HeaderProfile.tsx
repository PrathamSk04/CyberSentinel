
import React, { useEffect, useRef, useState } from "react";
import { useAuth } from "../../contexts/AuthContext";
import { useNavigate } from "react-router-dom";

interface HeaderProfileProps {
  className?: string;
}

export const HeaderProfile: React.FC<HeaderProfileProps> = ({
  className = "",
}) => {
  const { user, loading, logout } = useAuth();
  const navigate = useNavigate();

  const [isMenuOpen, setIsMenuOpen] = useState(false);
  const dropdownRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const handleOutsideClick = (event: MouseEvent) => {
      if (
        dropdownRef.current &&
        event.target instanceof Node &&
        !dropdownRef.current.contains(event.target)
      ) {
        setIsMenuOpen(false);
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setIsMenuOpen(false);
      }
    };

    document.addEventListener("mousedown", handleOutsideClick);
    document.addEventListener("keydown", handleKeyDown);

    return () => {
      document.removeEventListener("mousedown", handleOutsideClick);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, []);

  if (loading || !user) return null;

  const avatarName = user.full_name
    ? user.full_name.charAt(0).toUpperCase()
    : user.email.charAt(0).toUpperCase();

  const handleLogout = async () => {
    setIsMenuOpen(false);
    await logout();
  };

  return (
    <div className={`relative ${className}`} ref={dropdownRef}>
      <button
        type="button"
        onClick={() => setIsMenuOpen((open) => !open)}
        className="flex flex-col items-center gap-1 rounded-full px-3 py-2 hover:bg-primary/5 focus:outline-none focus:ring-2 focus:ring-primary focus:ring-offset-2"
        aria-label="Profile menu"
        aria-expanded={isMenuOpen}
      >
        <span className="flex h-8 w-8 items-center justify-center rounded-full bg-primary text-sm font-semibold text-white">
          {avatarName}
        </span>

        <span className="max-w-28 truncate text-xs">
          {user.full_name || "Profile"}
        </span>
      </button>

      {isMenuOpen && (
        <div className="absolute right-0 top-full z-50 mt-2 w-60 rounded-lg border border-border bg-surface p-3 shadow-lg">
          <div className="mb-3 text-center">
            <span className="mx-auto flex h-14 w-14 items-center justify-center rounded-full bg-primary text-xl font-semibold text-white">
              {avatarName}
            </span>

            <p className="mt-2 text-sm font-medium text-foreground">
              {user.full_name || user.username}
            </p>

            <p className="text-xs text-muted-foreground">
              {user.email}
            </p>
          </div>

          <div className="border-t border-border pt-2">
            <button
              type="button"
              onClick={() => {
                setIsMenuOpen(false);
                navigate("/profile");
              }}
              className="w-full rounded-md px-3 py-2 text-left text-sm hover:bg-primary/5"
            >
              My Profile
            </button>

            <button
              type="button"
              onClick={handleLogout}
              className="w-full rounded-md px-3 py-2 text-left text-sm text-red-500 hover:bg-red-500/5"
            >
              Logout
            </button>
          </div>
        </div>
      )}
    </div>
  );
};

export default HeaderProfile;
