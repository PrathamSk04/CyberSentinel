import React from "react";
import { Globe } from "lucide-react";
import { useAuth } from "../../contexts/AuthContext";
import { ProfileDropdown } from "../profile/ProfileDropdown";

interface HeaderNavProps {
  className?: string;
}

export const HeaderNav: React.FC<HeaderNavProps> = ({
  className = "",
}) => {
  const { user, loading } = useAuth();

  if (loading || !user) return null;

  const languageNames: Record<string, string> = {
    en: "English",
    hi: "Hindi",
    mr: "Marathi",
  };

  return (
    <header
      className={`flex items-center justify-between border-b border-border bg-background px-4 py-4 ${className}`}
    >
      <div className="flex items-center gap-4">
        <div className="flex items-center gap-2">
          <div className="flex h-8 w-8 items-center justify-center rounded-md bg-primary">
            <span className="text-sm font-semibold text-white">CS</span>
          </div>

          <span className="text-xl font-semibold text-foreground">
            CyberSentinel
          </span>
        </div>

        <nav>
          <ul className="hidden items-center gap-6 md:flex">
            <li>
              <a
                href="/dashboard"
                className={`text-sm hover:text-primary ${user.role === "admin"
                  ? "text-foreground"
                  : "text-muted-foreground"
                  }`}
              >
                Dashboard
              </a>
            </li>

            <li>
              <a href="/threatpulse" className="relative text-sm">
                ThreatPulse
                <span className="absolute -right-2 -top-1 h-2 w-2 rounded-full bg-green-500" />
              </a>
            </li>

            <li>
              <a
                href="/history"
                className="text-sm text-muted-foreground hover:text-foreground"
              >
                History
              </a>
            </li>
          </ul>
        </nav>
      </div>

      <div className="flex items-center gap-3">
        <ProfileDropdown />

        <div className="flex items-center gap-2 text-sm text-foreground">
          <Globe className="h-4 w-4" />
          <span>
            {languageNames[user.preferred_language] || "English"}
          </span>
        </div>

        <div className="hidden items-center gap-2 rounded-full border border-primary/20 bg-primary/10 p-2 sm:flex">
          <span className="text-xs font-medium text-primary">
            AI Threat Protection Active
          </span>
          <span className="h-2 w-2 rounded-full bg-green-500" />
        </div>
      </div>
    </header>
  );
};

export default HeaderNav;