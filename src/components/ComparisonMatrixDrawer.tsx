import { ArrowUpRight, Columns2, X } from 'lucide-react';
import type { MechanismId } from '../core/protocolTypes';

interface ComparisonMatrixDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  onJumpToMode: (mode: MechanismId) => void;
}

export function ComparisonMatrixDrawer({
  isOpen,
  onClose,
  onJumpToMode,
}: ComparisonMatrixDrawerProps) {
  if (!isOpen) return null;

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <aside
        className="overlay-drawer wide"
        onClick={(e) => e.stopPropagation()}
        aria-label="Bảng so sánh"
      >
        <div className="drawer-header">
          <div className="drawer-title">
            <Columns2 size={20} />
            <h2>So sánh các cơ chế xác thực (Bảng 1 / Slide 20)</h2>
          </div>
          <button
            type="button"
            className="tool-btn icon-only"
            onClick={onClose}
            aria-label="Đóng"
          >
            <X size={18} />
          </button>
        </div>

        <div className="drawer-body">
          <table className="academic-table">
            <thead>
              <tr>
                <th>Tiêu chí</th>
                <th>
                  <button
                    type="button"
                    className="jump-link"
                    onClick={() => {
                      onJumpToMode('PIV');
                      onClose();
                    }}
                  >
                    PIV 9E/9A <ArrowUpRight size={14} />
                  </button>
                </th>
                <th>
                  <button
                    type="button"
                    className="jump-link"
                    onClick={() => {
                      onJumpToMode('EMV');
                      onClose();
                    }}
                  >
                    EMV <ArrowUpRight size={14} />
                  </button>
                </th>
                <th>
                  <button
                    type="button"
                    className="jump-link"
                    onClick={() => {
                      onJumpToMode('AKA');
                      onClose();
                    }}
                  >
                    UMTS AKA <ArrowUpRight size={14} />
                  </button>
                </th>
                <th>
                  <button
                    type="button"
                    className="jump-link"
                    onClick={() => {
                      onJumpToMode('MIFARE');
                      onClose();
                    }}
                  >
                    MIFARE EV1 <ArrowUpRight size={14} />
                  </button>
                </th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td><strong>Loại chip</strong></td>
                <td>Vi xử lý (Dual interface)</td>
                <td>Vi xử lý (Tiếp xúc)</td>
                <td>Vi xử lý (USIM)</td>
                <td>Thẻ nhớ (RF)</td>
              </tr>
              <tr>
                <td><strong>Mục đích</strong></td>
                <td>Xác thực thẻ (9E) / chủ thẻ (9A)</td>
                <td>Xác thực thẻ &amp; giao dịch</td>
                <td>Xác thực hai phía &amp; khóa phiên</td>
                <td>Lưu trạng thái vé lượt</td>
              </tr>
              <tr>
                <td><strong>Bên xác minh</strong></td>
                <td>Hệ thống cửa</td>
                <td>Ngân hàng phát hành</td>
                <td>USIM &amp; mạng phục vụ</td>
                <td>Hệ thống cổng vé</td>
              </tr>
              <tr>
                <td><strong>Loại khóa</strong></td>
                <td>ECDSA P-256</td>
                <td>Khóa phiên MAC</td>
                <td>Khóa dài hạn K</td>
                <td>Mật khẩu 4 byte</td>
              </tr>
              <tr>
                <td><strong>Bằng chứng</strong></td>
                <td>Chứng thư + σ (DER)</td>
                <td>ARQC, ARPC</td>
                <td>AUTN (MAC+SQN), RES</td>
                <td>Trang EEPROM 4 byte</td>
              </tr>
              <tr>
                <td><strong>Căn cứ tin cậy</strong></td>
                <td>CA &amp; CRL (18h)</td>
                <td>Khóa MK ngân hàng</td>
                <td>Vector từ mạng nhà</td>
                <td>Mạch điều khiển cố định</td>
              </tr>
              <tr>
                <td><strong>Giới hạn</strong></td>
                <td>9E thiếu PIN; dễ Relay</td>
                <td>ARQC ≠ hạn mức</td>
                <td>AUTN không xác thực riêng SN</td>
                <td>Không ký số; Counter mở</td>
              </tr>
            </tbody>
          </table>
        </div>
      </aside>
    </div>
  );
}
