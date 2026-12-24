import { AlertTriangle, CheckCircle2, Info, XCircle } from 'lucide-react';
import type { ThreeLayerVerdict, VerdictTileState } from '../core/protocolTypes';

interface ThreeLayerVerdictStripProps {
  verdict: ThreeLayerVerdict;
}

function ToneIcon({ tone }: { tone: VerdictTileState['tone'] }) {
  if (tone === 'ok') return <CheckCircle2 size={15} />;
  if (tone === 'err') return <XCircle size={15} />;
  if (tone === 'warn') return <AlertTriangle size={15} />;
  return <Info size={15} />;
}

export function ThreeLayerVerdictStrip({ verdict }: ThreeLayerVerdictStripProps) {
  const tiles: Array<{
    key: 'apdu' | 'crypto' | 'policy';
    stepTitle: string;
    state: VerdictTileState;
  }> = [
    { key: 'apdu', stepTitle: '① Giao tiếp & Lệnh APDU', state: verdict.apdu },
    { key: 'crypto', stepTitle: '② Bằng chứng Mật mã', state: verdict.crypto },
    { key: 'policy', stepTitle: '③ Người dùng & Cấp quyền', state: verdict.policy },
  ];

  return (
    <section
      className="verdict-strip"
      data-testid="verification-status"
      aria-label="Kết luận tách biệt 3 tầng"
    >
      {tiles.map((tile) => (
        <div
          key={tile.key}
          className={`verdict-card tone-${tile.state.tone}`}
          data-testid={`verdict-tile-${tile.key}`}
        >
          <div className="verdict-card-head">
            <span className="verdict-layer-title">{tile.stepTitle}</span>
            <span className={`verdict-badge tone-${tile.state.tone}`}>
              <ToneIcon tone={tile.state.tone} />
              {tile.state.badge}
            </span>
          </div>
          <div className="verdict-headline">{tile.state.headline}</div>
          <div className="verdict-detail">{tile.state.detail}</div>
        </div>
      ))}
    </section>
  );
}
