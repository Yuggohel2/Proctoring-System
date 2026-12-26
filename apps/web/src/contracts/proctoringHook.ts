import type * as monaco from 'monaco-editor';
import type { AccommodationFlags, BaselineMetrics, SpotCheckPrompt } from '@proctor/shared';

/**
 * FROZEN SEAM 3 (Samiya <-> Karan).
 * Do NOT modify on feature branches without a Lead PR approved by Yug.
 */

export interface ProctoringHookConfig {
  enabled: boolean;
  codingMode: boolean;
  enrolledDeviceId: string | null;
  enrollmentEmbedding: number[] | null;
  baselineMetrics: BaselineMetrics | null;
  accommodationFlags: AccommodationFlags;
}

export interface ProctoringEngineHandle {
  health: {
    workerMode: 'WORKER_WEBGL' | 'WORKER_CPU' | 'MAIN_FALLBACK';
    cameraActive: boolean;
    micActive: boolean;
    fps: number;
    lowLighting: boolean;
    offlineBuffered: number;
  };
  statusBadge: 'OK' | 'WARN' | 'ALERT' | 'RECONNECTING';
  watermarkData: { text: string; active: boolean };
  activeSpotCheck: SpotCheckPrompt | null;
  registerMonacoEditor: (editor: monaco.editor.IStandaloneCodeEditor | null) => void;
  flushNow: () => Promise<void>;
}

export type UseProctoringEngine = (
  attemptId: string | null,
  config: ProctoringHookConfig,
) => ProctoringEngineHandle;

/**
 * Local-dev ONLY stub so Karan can build/test ExamWorkspace UI before Samiya merges M1.
 */
export const useDevProctoringStub: UseProctoringEngine = (attemptId, config) => ({
  health: {
    workerMode: 'WORKER_CPU',
    cameraActive: config.enabled,
    micActive: config.enabled,
    fps: config.enabled ? 2 : 0,
    lowLighting: false,
    offlineBuffered: 0,
  },
  statusBadge: config.enabled ? 'OK' : 'RECONNECTING',
  watermarkData: {
    text: attemptId ? `DEV-STUB · ${attemptId}` : 'DEV-STUB',
    active: config.enabled,
  },
  activeSpotCheck: null,
  registerMonacoEditor: () => {
    // Wired to Samiya's softwareMonitor in M1
  },
  flushNow: async () => {
    // Wired to Samiya's sync/flush queue in M1
  },
});
