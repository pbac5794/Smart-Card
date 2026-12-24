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
        aria-label="Bảng so sánh 4 cơ chế thẻ thông minh"
      >
        <div className="drawer-header">
          <div className="drawer-title">
            <Columns2 size={17} />
            <div>
              <h2>So sánh các cơ chế xác thực (Bảng 1 / Slide 20)</h2>
              <p>Khác nhau ở nguồn tin cậy và mục đích — không xếp hạng chỉ theo loại khóa</p>
            </div>
          </div>
          <button
            type="button"
            className="tool-btn icon-only"
            onClick={onClose}
            aria-label="Đóng bảng so sánh"
          >
            <X size={16} />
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
                    PIV 9E / 9A <ArrowUpRight size={12} />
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
                    EMV Trực tuyến <ArrowUpRight size={12} />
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
                    UMTS AKA <ArrowUpRight size={12} />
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
                    MIFARE EV1 <ArrowUpRight size={12} />
                  </button>
                </th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>
                  <strong>Loại chip</strong>
                </td>
                <td>Thẻ vi xử lý (Dual interface)</td>
                <td>Thẻ vi xử lý (Tiếp xúc)</td>
                <td>Thẻ vi xử lý (USIM)</td>
                <td>Thẻ nhớ (Không tiếp xúc)</td>
              </tr>
              <tr>
                <td>
                  <strong>Mục đích</strong>
                </td>
                <td>Xác thực thẻ (9E) / chủ thẻ (9A)</td>
                <td>Xác thực thẻ &amp; dữ liệu giao dịch</td>
                <td>Xác thực hai phía &amp; thiết lập khóa</td>
                <td>Lưu/cập nhật trạng thái vé lượt</td>
              </tr>
              <tr>
                <td>
                  <strong>Bên xác minh</strong>
                </td>
                <td>Hệ thống kiểm soát ra vào</td>
                <td>Tổ chức phát hành (ngân hàng)</td>
                <td>USIM và mạng phục vụ</td>
                <td>Hệ thống cổng vé</td>
              </tr>
              <tr>
                <td>
                  <strong>Loại khóa</strong>
                </td>
                <td>Bất đối xứng (ECDSA P-256)</td>
                <td>Khóa phiên đối xứng (MAC)</td>
                <td>Khóa đối xứng dài hạn K</td>
                <td>Mật khẩu vùng nhớ (4 byte)</td>
              </tr>
              <tr>
                <td>
                  <strong>Bằng chứng</strong>
                </td>
                <td>Chứng thư + chữ ký σ (DER)</td>
                <td>ARQC, ARPC (nếu có)</td>
                <td>AUTN (MAC + SQN), RES / XRES</td>
                <td>Đọc/ghi trang 4 byte</td>
              </tr>
              <tr>
                <td>
                  <strong>Căn cứ tin cậy</strong>
                </td>
                <td>Chứng thư CA &amp; CRL (18h)</td>
                <td>Khóa do ngân hàng quản lý</td>
                <td>Vector xác thực từ mạng nhà</td>
                <td>Điều kiện ghi của mạch cố định</td>
              </tr>
              <tr>
                <td>
                  <strong>Giới hạn cốt lõi</strong>
                </td>
                <td>9E không xác minh người dùng; dễ Relay</td>
                <td>ARQC không tự cấp phép tài khoản</td>
                <td>AUTN không xác thực riêng mạng phục vụ</td>
                <td>Không ký thử thách; bộ đếm không khóa</td>
              </tr>
            </tbody>
          </table>

          <div className="slide-callout">
            <strong>Nguyên tắc chọn thẻ (Slide 21 &amp; 22):</strong> Xác định dữ liệu cần bảo vệ → Ai giữ khóa → Ai kiểm tra → Kết quả dùng để ra quyết định gì.
          </div>
        </div>
      </aside>
    </div>
  );
}
