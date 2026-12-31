import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";

import { ProtectedRoute } from "./components/auth/ProtectedRoute";
import { AuthProvider } from "./contexts/AuthContext";
import { AppLayout } from "./layouts/AppLayout";
import { AnomalyPage } from "./pages/AnomalyPage";
import { ForgotPasswordPage } from "./pages/ForgotPasswordPage";
import { GoogleOtpPage } from "./pages/GoogleOtpPage";
import { HistoryPage } from "./pages/HistoryPage";
import { HomePage } from "./pages/HomePage";
import { LoginPage } from "./pages/LoginPage";
import { ProfilePage } from "./pages/ProfilePage";
import { RegisterPage } from "./pages/RegisterPage";
import { ScannerPage } from "./pages/ScannerPage";
import { ThreatPulsePage } from "./pages/ThreatPulsePage";

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          {/* Public Authentication Routes */}
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route path="/verify-google-otp" element={<GoogleOtpPage />} />
          <Route path="/forgot-password" element={<ForgotPasswordPage />} />

          {/* Protected Application Routes */}
          <Route element={<ProtectedRoute />}>
            <Route element={<AppLayout />}>
              <Route path="/" element={<HomePage />} />
              <Route path="/dashboard" element={<Navigate to="/" replace />} />
              <Route path="/scanner" element={<ScannerPage />} />
              <Route path="/history" element={<HistoryPage />} />
              <Route path="/anomaly" element={<AnomalyPage />} />
              <Route path="/threatpulse" element={<ThreatPulsePage />} />
              <Route path="/profile" element={<ProfilePage />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Route>
          </Route>
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;
