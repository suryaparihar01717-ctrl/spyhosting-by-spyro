// Continuous-timeline audio engine + synthesized Web Audio UI sound effects.
// Mute NEVER pauses the virtual track timeline; unmuting seeks back to the live anchor.

class SpyAudioEngine {
  private ctx: AudioContext | null = null;
  private masterGain: GainNode | null = null;
  private musicGain: GainNode | null = null;
  private audioEl: HTMLAudioElement | null = null;
  private padNodes: OscillatorNode[] = [];
  private padRunning = false;

  private volume = 0.55;
  private muted = false;
  private suppressed = true; // paused until "Get Started" or inside suppressed stage
  private unlocked = false;

  // Virtual continuous timeline anchor
  private timelineAnchorPerfMs = performance.now();
  private timelineAnchorTrackSec = 0;
  private knownDurationSec = 180;
  private customTrackUrl = '';

  private ensureContext(): AudioContext | null {
    if (typeof window === 'undefined') return null;
    if (!this.ctx) {
      const Ctx = window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
      if (!Ctx) return null;
      this.ctx = new Ctx();
      this.masterGain = this.ctx.createGain();
      this.masterGain.gain.value = this.muted ? 0 : this.volume;
      this.masterGain.connect(this.ctx.destination);

      this.musicGain = this.ctx.createGain();
      this.musicGain.gain.value = 0.14;
      this.musicGain.connect(this.masterGain);
    }
    if (this.ctx.state === 'suspended') {
      void this.ctx.resume().catch(() => {});
    }
    return this.ctx;
  }

  private getVirtualTrackSec(): number {
    const elapsedSec = (performance.now() - this.timelineAnchorPerfMs) / 1000;
    const dur = Math.max(1, this.knownDurationSec);
    return (this.timelineAnchorTrackSec + elapsedSec) % dur;
  }

  private syncMediaOutput(): void {
    const ctx = this.ctx;
    if (this.masterGain && ctx) {
      this.masterGain.gain.setTargetAtTime(this.muted ? 0 : this.volume, ctx.currentTime, 0.04);
    }
    const shouldPlay = this.unlocked && !this.suppressed;
    if (this.customTrackUrl) {
      if (!this.audioEl) {
        this.audioEl = new Audio(this.customTrackUrl);
        this.audioEl.loop = true;
        this.audioEl.preload = 'auto';
        this.audioEl.onloadedmetadata = () => {
          if (this.audioEl && Number.isFinite(this.audioEl.duration) && this.audioEl.duration > 1) {
            this.knownDurationSec = this.audioEl.duration;
          }
        };
      }
      this.stopPad();
      this.audioEl.volume = this.muted ? 0 : Math.min(1, this.volume * 0.5);
      if (shouldPlay && !this.muted) {
        const target = this.getVirtualTrackSec();
        if (Math.abs(this.audioEl.currentTime - target) > 0.35) {
          try {
            this.audioEl.currentTime = target;
          } catch {
            // ignore seek error before metadata ready
          }
        }
        void this.audioEl.play().catch(() => {});
      } else {
        this.audioEl.pause();
      }
      return;
    }

    // Default continuous synthesized crystal ambient pad when no MP3 URL is set
    if (shouldPlay && !this.muted && this.volume > 0.01) {
      this.startPad();
    } else {
      this.stopPad();
    }
  }

  private startPad(): void {
    if (this.padRunning) return;
    const ctx = this.ensureContext();
    if (!ctx || !this.musicGain) return;
    const freqs = [174.61, 220, 261.63, 329.63]; // gentle airy Fmaj7/Am crystal drone
    const filter = ctx.createBiquadFilter();
    filter.type = 'lowpass';
    filter.frequency.value = 680;
    filter.connect(this.musicGain);

    this.padNodes = freqs.map((f, idx) => {
      const osc = ctx.createOscillator();
      osc.type = idx % 2 === 0 ? 'sine' : 'triangle';
      osc.frequency.value = f;
      const g = ctx.createGain();
      g.gain.value = 0.05;
      osc.connect(g);
      g.connect(filter);
      osc.start();
      return osc;
    });
    this.padRunning = true;
  }

  private stopPad(): void {
    if (!this.padRunning) return;
    for (const osc of this.padNodes) {
      try {
        osc.stop();
        osc.disconnect();
      } catch {
        // ignore already stopped
      }
    }
    this.padNodes = [];
    this.padRunning = false;
  }

  public unlockFromGesture(): void {
    this.unlocked = true;
    this.ensureContext();
    this.syncMediaOutput();
  }

  public setCustomTrack(url: string): void {
    if (this.customTrackUrl === url) return;
    if (this.audioEl) {
      this.audioEl.pause();
      this.audioEl = null;
    }
    this.customTrackUrl = url;
    this.timelineAnchorPerfMs = performance.now();
    this.timelineAnchorTrackSec = 0;
    this.syncMediaOutput();
  }

  public setVolume(next: number): void {
    this.volume = Math.max(0, Math.min(1, next));
    this.syncMediaOutput();
  }

  public getVolume(): number {
    return this.volume;
  }

  public setMuted(mute: boolean): void {
    // Do NOT pause timeline anchor; virtual clock keeps ticking
    this.muted = mute;
    this.syncMediaOutput();
  }

  public isMuted(): boolean {
    return this.muted;
  }

  public setSuppressed(suppressed: boolean): void {
    this.suppressed = suppressed;
    this.syncMediaOutput();
  }

  public playClickSfx(): void {
    if (!this.unlocked || this.muted || this.volume <= 0.001) return;
    const ctx = this.ensureContext();
    if (!ctx || !this.masterGain) return;
    const now = ctx.currentTime;
    const osc = ctx.createOscillator();
    const filter = ctx.createBiquadFilter();
    const gain = ctx.createGain();
    osc.type = 'sine';
    osc.frequency.setValueAtTime(540, now);
    filter.type = 'lowpass';
    filter.frequency.value = 1800;
    gain.gain.setValueAtTime(0.001, now);
    gain.gain.linearRampToValueAtTime(0.16, now + 0.008);
    gain.gain.exponentialRampToValueAtTime(0.0008, now + 0.09);
    osc.connect(filter);
    filter.connect(gain);
    gain.connect(this.masterGain);
    osc.start(now);
    osc.stop(now + 0.095);
  }

  public playLogoRevealSfx(): void {
    if (this.muted || this.volume <= 0.001) return;
    const ctx = this.ensureContext();
    if (!ctx || !this.masterGain) return;
    const notes = [220, 329.63, 440, 659.25];
    const filter = ctx.createBiquadFilter();
    filter.type = 'lowpass';
    filter.frequency.value = 2400;
    filter.connect(this.masterGain);

    notes.forEach((freq, i) => {
      const start = ctx.currentTime + i * 0.09;
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(freq, start);
      gain.gain.setValueAtTime(0.001, start);
      gain.gain.linearRampToValueAtTime(0.12, start + 0.03);
      gain.gain.exponentialRampToValueAtTime(0.0008, start + 0.75);
      osc.connect(gain);
      gain.connect(filter);
      osc.start(start);
      osc.stop(start + 0.78);
    });
  }

  public playActionChimeSfx(): void {
    if (!this.unlocked || this.muted || this.volume <= 0.001) return;
    const ctx = this.ensureContext();
    if (!ctx || !this.masterGain) return;
    const seq: Array<{ f: number; t: OscillatorType }> = [
      { f: 440, t: 'triangle' },
      { f: 587.33, t: 'sine' },
      { f: 880, t: 'sine' },
    ];
    seq.forEach((n, i) => {
      const start = ctx.currentTime + i * 0.08;
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = n.t;
      osc.frequency.setValueAtTime(n.f, start);
      gain.gain.setValueAtTime(0.001, start);
      gain.gain.linearRampToValueAtTime(0.13, start + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0008, start + 0.45);
      osc.connect(gain);
      gain.connect(this.masterGain!);
      osc.start(start);
      osc.stop(start + 0.48);
    });
  }

  public playNotificationChimeSfx(): void {
    if (!this.unlocked || this.muted || this.volume <= 0.001) return;
    const ctx = this.ensureContext();
    if (!ctx || !this.masterGain) return;
    const seq: Array<{ f: number; t: OscillatorType }> = [
      { f: 659.25, t: 'sine' },
      { f: 880, t: 'sine' },
      { f: 1174.66, t: 'triangle' },
    ];
    seq.forEach((n, i) => {
      const start = ctx.currentTime + i * 0.09;
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = n.t;
      osc.frequency.setValueAtTime(n.f, start);
      gain.gain.setValueAtTime(0.001, start);
      gain.gain.linearRampToValueAtTime(0.1, start + 0.015);
      gain.gain.exponentialRampToValueAtTime(0.0008, start + 0.42);
      osc.connect(gain);
      gain.connect(this.masterGain!);
      osc.start(start);
      osc.stop(start + 0.45);
    });
  }
}

export const audioEngine = new SpyAudioEngine();
