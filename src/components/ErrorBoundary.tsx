import { Component, type ErrorInfo, type ReactNode } from 'react';
import { sanitizeUiErrorMessage } from '../utils/security';

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends Component<Props, State> {
  public state: State = { hasError: false, message: '' };

  public static getDerivedStateFromError(error: Error): State {
    return { hasError: true, message: sanitizeUiErrorMessage(error) };
  }

  public componentDidCatch(_error: Error, _info: ErrorInfo): void {
    // Error captured cleanly without leaking stack trace in UI
  }

  public render() {
    if (this.state.hasError) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-[#EEF3FA] p-6">
          <div className="crystal-glass-strong max-w-md rounded-3xl p-8 text-center">
            <h1 className="font-display text-xl font-bold text-[#0F172A]">Something interrupted the panel</h1>
            <p className="mt-2 text-sm text-[#475569]">{this.state.message}</p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="mt-6 rounded-2xl bg-[#0284C7] px-5 py-2.5 text-sm font-semibold text-white hover:bg-[#0369A1]"
            >
              Reload SpyHosting
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
