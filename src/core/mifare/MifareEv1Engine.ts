import type {
  ProtocolStepEvent,
  SimulationRunResult,
} from '../protocolTypes';

export interface MifarePage {
  page: number;
  label: string;
  hex: string;
  writable: boolean;
  pwdProtected: boolean;
}

export interface MifareSnapshot {
  pages: MifarePage[];
  counter24: number;
  pwdAuthedInSession: boolean;
}

/**
 * Fixed-logic contactless memory IC simulation: MIFARE Ultralight EV1 (Slides 5 & 16).
 * NO CPU, NO challenge-response signing — only 4-byte EEPROM pages, optional PWD_AUTH,
 * and a 24-bit monotonic counter readable/incrementable WITHOUT password!
 */
export class MifareEv1Engine {
  #ticketStatusPage = '00 00 00 01'; // 01 = CHƯA DÙNG, 00 = ĐÃ DÙNG
  #counter24 = 0;
  #pwdAuthed = false;
  #password = '2026';

  getSnapshot(): MifareSnapshot {
    return {
      pages: [
        { page: 0, label: 'UID (0–3)', hex: '04 7A 21 9C', writable: false, pwdProtected: false },
        { page: 1, label: 'UID (4–6)', hex: '5E 12 80 44', writable: false, pwdProtected: false },
        { page: 4, label: 'Mã vé', hex: '56 45 30 31', writable: true, pwdProtected: true },
        {
          page: 5,
          label: this.#ticketStatusPage === '00 00 00 01' ? 'Trạng thái (CHƯA DÙNG)' : 'Trạng thái (ĐÃ DÙNG)',
          hex: this.#ticketStatusPage,
          writable: true,
          pwdProtected: true,
        },
      ],
      counter24: this.#counter24,
      pwdAuthedInSession: this.#pwdAuthed,
    };
  }

  resetSession(): void {
    this.#pwdAuthed = false;
  }

  issueFreshTicket(): SimulationRunResult {
    this.#ticketStatusPage = '00 00 00 01';
    this.#pwdAuthed = true;
    return {
      mechanism: 'MIFARE',
      scenarioLabel: 'Phát hành vé mới (Ghi Page 5 = 01)',
      steps: [
        {
          stepNumber: 1,
          from: 'VERIFIER',
          to: 'CARD',
          shortLabel: 'PWD_AUTH (2026) + WRITE Page 5',
          detail: 'Hệ thống phát hành xác thực mật khẩu 4B rồi ghi trạng thái ban đầu 00 00 00 01 (CHƯA DÙNG).',
          apduHex: 'A2 05 00 00 00 01',
          responseHex: 'ACK (0A)',
          statusWord: '90 00',
          activeChipZone: 'EEPROM_PAGE',
        },
      ],
      verdict: {
        apdu: {
          tone: 'ok',
          badge: 'ACK (0A)',
          headline: 'Đã ghi trang EEPROM 4 byte',
          detail: 'Page 5 = 00 00 00 01',
        },
        crypto: {
          tone: 'warn',
          badge: 'THẺ NHỚ (KHÔNG CPU)',
          headline: 'Chỉ có mật khẩu vùng nhớ',
          detail: 'Không ký được thử thách mật mã mới.',
        },
        policy: {
          tone: 'ok',
          badge: 'VÉ SẴN SÀNG',
          headline: 'Có thể quét qua cổng',
          detail: 'Cổng sẽ đọc trạng thái và đổi thành ĐÃ DÙNG.',
        },
      },
      summaryNote: 'Slide 16: MIFARE Ultralight EV1 có 48/128 byte EEPROM chia trang 4 byte.',
    };
  }

  tapGate(usePassword: boolean): SimulationRunResult {
    const steps: ProtocolStepEvent[] = [];
    this.#pwdAuthed = false;

    steps.push({
      stepNumber: 1,
      from: 'TERMINAL',
      to: 'CARD',
      shortLabel: 'READ Page 5 (30 05)',
      detail: `Cổng vé đọc trạng thái hiện tại ở trang 5: ${this.#ticketStatusPage}.`,
      apduHex: '30 05',
      responseHex: this.#ticketStatusPage,
      statusWord: '90 00',
      activeChipZone: 'EEPROM_PAGE',
    });

    const isUnused = this.#ticketStatusPage === '00 00 00 01';
    if (!isUnused) {
      steps.push({
        stepNumber: 2,
        from: 'VERIFIER',
        to: 'TERMINAL',
        shortLabel: 'Vé đã sử dụng (Từ chối)',
        detail: 'Hệ thống cổng thấy Page 5 = 00 00 00 00 (ĐÃ DÙNG) nên từ chối cho qua.',
        isError: true,
      });
      return {
        mechanism: 'MIFARE',
        scenarioLabel: 'Quét vé đã dùng',
        steps,
        verdict: {
          apdu: { tone: 'ok', badge: 'READ OK', headline: 'Đọc Page 5 thành công', detail: '00 00 00 00' },
          crypto: { tone: 'warn', badge: 'KHÔNG KÝ SỐ', headline: 'Chỉ đối chiếu dữ liệu tĩnh', detail: 'Chip không tự quyết định hợp lệ.' },
          policy: { tone: 'err', badge: 'TỪ CHỐI', headline: 'Vé đã dùng trước đó', detail: 'Hệ thống cổng từ chối.' },
        },
        summaryNote: 'Hệ thống cổng phải tự quản lý quy tắc nghiệp vụ của vé.',
      };
    }

    if (!usePassword) {
      steps.push({
        stepNumber: 2,
        from: 'TERMINAL',
        to: 'CARD',
        shortLabel: 'WRITE Page 5 không mật khẩu',
        detail: 'Mạch điều khiển chặn ghi vì chưa gọi PWD_AUTH (trả NAK 04).',
        apduHex: 'A2 05 00 00 00 00',
        responseHex: 'NAK (04)',
        statusWord: '69 82',
        isError: true,
        activeChipZone: 'BLOCKED',
      });
      return {
        mechanism: 'MIFARE',
        scenarioLabel: 'Ghi Page 5 thiếu PWD_AUTH',
        steps,
        verdict: {
          apdu: { tone: 'err', badge: 'NAK (04)', headline: 'Mạch điều khiển chặn ghi', detail: 'Thiếu PWD_AUTH.' },
          crypto: { tone: 'warn', badge: 'MẬT KHẨU CỐ ĐỊNH', headline: 'Không phải bảo vệ mức cao', detail: 'Chỉ kiểm soát thao tác vùng nhớ.' },
          policy: { tone: 'err', badge: 'TỪ CHỐI', headline: 'Không đổi được trạng thái vé', detail: 'Bật PWD_AUTH để ghi hợp lệ.' },
        },
        summaryNote: 'Slide 16: Mạch điều khiển từ chối ghi nếu sai điều kiện truy cập.',
      };
    }

    // PWD_AUTH + WRITE
    this.#pwdAuthed = true;
    this.#ticketStatusPage = '00 00 00 00';
    steps.push({
      stepNumber: 2,
      from: 'TERMINAL',
      to: 'CARD',
      shortLabel: `PWD_AUTH (${this.#password}) → ACK`,
      detail: 'Mở quyền ghi tạm thời cho vùng Page 4–5.',
      apduHex: '1B 32 30 32 36',
      responseHex: '80 80 (PACK)',
      statusWord: '90 00',
      activeChipZone: 'EEPROM_PAGE',
    });
    steps.push({
      stepNumber: 3,
      from: 'TERMINAL',
      to: 'CARD',
      shortLabel: 'WRITE Page 5 = ĐÃ DÙNG',
      detail: 'Cổng ghi 00 00 00 00 vào EEPROM và cho khách đi qua.',
      apduHex: 'A2 05 00 00 00 00',
      responseHex: 'ACK (0A)',
      statusWord: '90 00',
      activeChipZone: 'EEPROM_PAGE',
    });

    return {
      mechanism: 'MIFARE',
      scenarioLabel: 'Quét vé lượt hợp lệ',
      steps,
      verdict: {
        apdu: { tone: 'ok', badge: 'ACK (0A)', headline: 'Đọc & cập nhật Page 5', detail: '01 → 00 (ĐÃ DÙNG)' },
        crypto: { tone: 'warn', badge: 'KHÔNG KÝ THỬ THÁCH', headline: 'Chỉ là thẻ nhớ', detail: 'Đáp ứng tốt vé lượt, không thay thế PIV.' },
        policy: { tone: 'ok', badge: 'QUA CỔNG', headline: 'Chấp nhận vé lượt', detail: 'Quyết định nằm ở hệ thống cổng.' },
      },
      summaryNote: 'Slide 16 & 21: Nếu chỉ cần lưu trạng thái vé, thẻ nhớ là lựa chọn phù hợp.',
    };
  }

  incrementCounterWithoutPassword(): SimulationRunResult {
    this.#pwdAuthed = false;
    this.#counter24 += 1;
    return {
      mechanism: 'MIFARE',
      scenarioLabel: 'Tăng bộ đếm KHÔNG cần mật khẩu',
      steps: [
        {
          stepNumber: 1,
          from: 'ATTACKER',
          to: 'CARD',
          shortLabel: 'INCR_CNT (KHÔNG PWD_AUTH!)',
          detail: `Gửi A5 00 01 00 00 không cần mật khẩu → bộ đếm vẫn tăng lên ${this.#counter24}!`,
          apduHex: 'A5 00 01 00 00',
          responseHex: `ACK · Counter = ${this.#counter24}`,
          statusWord: '90 00',
          isWarning: true,
          activeChipZone: 'EEPROM_PAGE',
        },
      ],
      verdict: {
        apdu: { tone: 'ok', badge: 'ACK (0A)', headline: 'Bộ đếm vẫn tăng!', detail: `Counter = ${this.#counter24}` },
        crypto: { tone: 'err', badge: 'GIỚI HẠN PHẦN CỨNG', headline: 'PWD không che bộ đếm', detail: 'Vẫn đọc/tăng được không cần mật khẩu.' },
        policy: { tone: 'warn', badge: 'CẢNH BÁO', headline: 'Không dùng làm khóa mức cao', detail: 'Cần thẻ vi xử lý nếu cần bằng chứng mật mã.' },
      },
      summaryNote: 'Slide 16: Giới hạn của MIFARE Ultralight EV1 — bộ đếm đọc và tăng được không cần mật khẩu.',
    };
  }
}
