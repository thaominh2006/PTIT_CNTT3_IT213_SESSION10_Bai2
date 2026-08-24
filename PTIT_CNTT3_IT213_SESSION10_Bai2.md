## 1. Phân tích lỗi trong code cũ

### 1.1. Lớp `LangfuseConfig`

| # | Lỗi | Mức độ | Phân tích |
|---|---|---|---|
| 1 | **Hardcode API Key trực tiếp trong mã nguồn** (`pk-lf-...`, `sk-lf-...`) | Nghiêm trọng (Critical) | Secret Key (`sk-lf-...`) là khóa bí mật dùng để ghi dữ liệu vào dự án Langfuse. Khi hardcode trong source code, khóa này sẽ bị commit vào Git repository, lộ trong lịch sử commit vĩnh viễn kể cả khi xóa sau này, dễ bị đánh cắp nếu repo bị public nhầm hoặc bị truy cập trái phép. Đây là vi phạm nghiêm trọng nguyên tắc "Secrets Management" trong bảo mật ứng dụng ngân hàng. |
| 2 | **Không tách biệt cấu hình theo môi trường (env)** | Cao | Vì key bị hardcode cứng, không thể dùng key khác nhau cho `dev`, `staging`, `production` — mọi môi trường dùng chung một cặp key, tăng diện tấn công (attack surface) nếu key rò rỉ ở môi trường dev sẽ ảnh hưởng luôn tới production. |
| 3 | **Không có cấu hình timeout/retry cho client** | Trung bình | Việc khởi tạo `LangfuseClient` không có timeout khiến luồng xử lý giao dịch (transfer) có nguy cơ bị block nếu Langfuse server phản hồi chậm — ảnh hưởng trực tiếp đến trải nghiệm giao dịch tài chính thời gian thực. |

### 1.2. Lớp `TransferService`

| # | Lỗi | Mức độ | Phân tích |
|---|---|---|---|
| 4 | **Rò rỉ PII (Personally Identifiable Information) dạng plain-text vào trace** | Nghiêm trọng (Critical) | Chuỗi `input` và `output` của trace chứa nguyên văn tên người dùng (`user`), số tài khoản nhận (`toAccount`), và số tiền giao dịch (`amount`). Dữ liệu này được gửi thẳng lên hạ tầng Langfuse (kể cả khi self-host, đây vẫn là một hệ thống thứ cấp lưu trữ dữ liệu nhạy cảm ngoài phạm vi kiểm soát chặt của core banking) — vi phạm trực tiếp yêu cầu bảo mật thông tin khách hàng đặt ra trong Bài 1. |
| 5 | **Không có `sessionId`** | Cao | Trace được tạo rời rạc cho từng lần gọi `processTransfer`, không gắn với `sessionId` nào. Điều này khiến kỹ sư vận hành không thể nhóm các trace liên quan đến cùng một phiên giao dịch/phiên hội thoại của người dùng để truy vết luồng xử lý end-to-end khi có sự cố. |
| 6 | **Không có `userId` định danh tập trung** | Cao | Trace không gắn `userId` chuẩn hóa (chỉ nhét tên user vào chuỗi `input` dạng tự do), khiến việc lọc/thống kê traces theo từng khách hàng trên dashboard Langfuse gần như không thể thực hiện được, mất khả năng phân tích chi phí/hành vi theo từng user. |
| 7 | **Không xử lý exception khi gọi Langfuse SDK** | Trung bình | Nếu lệnh gọi `langfuseClient.trace(...)` hoặc `trace.output(...)` ném lỗi (mất kết nối mạng, timeout...), toàn bộ luồng `processTransfer` sẽ bị crash theo — một sự cố ở hệ thống giám sát (observability) không được phép làm gián đoạn nghiệp vụ lõi là chuyển tiền. |
| 8 | **Không đóng/kết thúc trace tường minh, không đo thời gian xử lý (latency)** | Thấp | Trace được tạo và gán output ngay, không có bước đánh dấu thời điểm kết thúc hoặc trạng thái (status) rõ ràng, làm giảm giá trị dữ liệu quan sát (observability) trên dashboard. |
| 9 | **Dùng `System.out.println` thay vì logging framework chuẩn** | Thấp | Không tận dụng được cấu hình log level, log rotation, hay tích hợp log tập trung (ELK/Splunk) vốn cần thiết trong hệ thống ngân hàng production. |

---

## 2. Chiến lược khắc phục

1. **Externalize API Key**: Chuyển `publicKey`, `secretKey`, `host` ra `application.yml`, đọc qua `@ConfigurationProperties(prefix = "langfuse")`, cho phép override bằng biến môi trường (`LANGFUSE_SECRET_KEY`) khi deploy — không commit giá trị thật vào Git.
2. **PII Masking**: Xây dựng một `PiiMaskingUtil` để che (mask) số tài khoản và số tiền trước khi đưa vào trace — chỉ giữ lại phần đủ để debug (VD: 3 số cuối tài khoản), không gửi nguyên văn danh tính khách hàng.
3. **Session & User tracking**: Bổ sung `sessionId` (theo phiên giao dịch, có thể sinh UUID hoặc lấy từ request context) và `userId` (định danh chuẩn hóa, không phải tên hiển thị) làm trường tường minh (`sessionId`, `userId`) của `Trace` thay vì nhét vào chuỗi `input` tự do.
4. **Resilience**: Bọc lệnh gọi Langfuse trong `try-catch`, đảm bảo lỗi tracing không làm sập luồng nghiệp vụ chuyển tiền; dùng SLF4J logging thay `System.out.println`.

---

## 3. Mã nguồn sau khi refactor

### 3.1. `LangfuseProperties.java` (mới — đọc cấu hình từ `application.yml`)

```java
package com.rikkeipay.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import jakarta.validation.constraints.NotBlank;

/**
 * Ánh xạ cấu hình Langfuse từ application.yml (prefix: langfuse).
 * Không hardcode API Key trong mã nguồn - toàn bộ giá trị được inject
 * từ file cấu hình hoặc biến môi trường khi deploy.
 */
@Validated
@ConfigurationProperties(prefix = "langfuse")
public class LangfuseProperties {

    @NotBlank(message = "langfuse.public-key khong duoc de trong")
    private String publicKey;

    @NotBlank(message = "langfuse.secret-key khong duoc de trong")
    private String secretKey;

    @NotBlank(message = "langfuse.host khong duoc de trong")
    private String host;

    private int connectTimeoutMs = 5000;

    private int readTimeoutMs = 5000;

    public String getPublicKey() {
        return publicKey;
    }

    public void setPublicKey(String publicKey) {
        this.publicKey = publicKey;
    }

    public String getSecretKey() {
        return secretKey;
    }

    public void setSecretKey(String secretKey) {
        this.secretKey = secretKey;
    }

    public String getHost() {
        return host;
    }

    public void setHost(String host) {
        this.host = host;
    }

    public int getConnectTimeoutMs() {
        return connectTimeoutMs;
    }

    public void setConnectTimeoutMs(int connectTimeoutMs) {
        this.connectTimeoutMs = connectTimeoutMs;
    }

    public int getReadTimeoutMs() {
        return readTimeoutMs;
    }

    public void setReadTimeoutMs(int readTimeoutMs) {
        this.readTimeoutMs = readTimeoutMs;
    }
}
```

### 3.2. `LangfuseConfig.java` (đã sửa)

```java
package com.rikkeipay.config;

import io.langfuse.client.LangfuseClient;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Cau hinh LangfuseClient bang gia tri doc tu LangfuseProperties
 * (application.yml / bien moi truong) - khong con hardcode API Key.
 */
@Configuration
@EnableConfigurationProperties(LangfuseProperties.class)
public class LangfuseConfig {

    @Bean
    public LangfuseClient langfuseClient(LangfuseProperties properties) {
        return LangfuseClient.builder()
                .publicKey(properties.getPublicKey())
                .secretKey(properties.getSecretKey())
                .host(properties.getHost())
                .connectTimeoutMs(properties.getConnectTimeoutMs())
                .readTimeoutMs(properties.getReadTimeoutMs())
                .build();
    }
}
```

### 3.3. `PiiMaskingUtil.java` (mới — tiện ích che dữ liệu nhạy cảm)

```java
package com.rikkeipay.util;

/**
 * Tien ich che (mask) thong tin nhay cam (PII) truoc khi gui du lieu
 * telemetry sang he thong giam sat ben ngoai luong nghiep vu loi (Langfuse).
 */
public final class PiiMaskingUtil {

    private PiiMaskingUtil() {
    }

    /**
     * Che so tai khoan, chi giu lai 3 ky tu cuoi.
     * VD: "0123456789" -> "*******789"
     */
    public static String maskAccountNumber(String accountNumber) {
        if (accountNumber == null || accountNumber.length() <= 3) {
            return "***";
        }
        int visibleLength = 3;
        String visiblePart = accountNumber.substring(accountNumber.length() - visibleLength);
        return "*".repeat(accountNumber.length() - visibleLength) + visiblePart;
    }

    /**
     * Che ten nguoi dung, chi giu lai ky tu dau tien.
     * VD: "Nguyen Van A" -> "N*** ***"
     */
    public static String maskUserName(String userName) {
        if (userName == null || userName.isBlank()) {
            return "***";
        }
        return userName.charAt(0) + "***";
    }

    /**
     * Lam tron so tien ve khoang gia tri (bucket) thay vi gui gia tri chinh xac,
     * du de phan tich xu huong ma khong lo chi tiet giao dich cua khach hang.
     * VD: 1,235,000 -> "~1,000,000 - 2,000,000"
     */
    public static String bucketAmount(double amount) {
        long lowerBound = ((long) amount / 1_000_000) * 1_000_000;
        long upperBound = lowerBound + 1_000_000;
        return String.format("~%,d - %,d VND", lowerBound, upperBound);
    }
}
```

### 3.4. `TransferService.java` (đã sửa)

```java
package com.rikkeipay.service;

import com.rikkeipay.util.PiiMaskingUtil;

import io.langfuse.client.LangfuseClient;
import io.langfuse.client.model.Trace;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.UUID;

/**
 * Xu ly nghiep vu chuyen tien va ghi trace giam sat len Langfuse.
 * Du lieu nhay cam (PII) duoc mask truoc khi dua vao trace;
 * moi trace deu gan sessionId va userId de phuc vu truy vet tap trung.
 */
@Service
public class TransferService {

    private static final Logger log = LoggerFactory.getLogger(TransferService.class);

    private final LangfuseClient langfuseClient;

    @Autowired
    public TransferService(LangfuseClient langfuseClient) {
        this.langfuseClient = langfuseClient;
    }

    public void processTransfer(String userId, String userName, String toAccount, double amount) {
        String sessionId = UUID.randomUUID().toString();

        String maskedUserName = PiiMaskingUtil.maskUserName(userName);
        String maskedToAccount = PiiMaskingUtil.maskAccountNumber(toAccount);
        String amountBucket = PiiMaskingUtil.bucketAmount(amount);

        Trace trace = null;
        try {
            trace = langfuseClient.trace(new Trace()
                    .name("bank-transfer")
                    .sessionId(sessionId)
                    .userId(userId)
                    .input(String.format(
                            "User %s chuyen tien den tai khoan %s, khoang tien: %s",
                            maskedUserName, maskedToAccount, amountBucket)));
        } catch (Exception ex) {
            // Loi tracing khong duoc phep lam gian doan nghiep vu chuyen tien
            log.warn("Khong the tao trace Langfuse cho giao dich, session={}", sessionId, ex);
        }

        log.info("Dang xu ly giao dich chuyen tien, session={}", sessionId);

        // ... logic nghiep vu chuyen tien thuc te duoc thuc hien o day ...
        boolean transferSuccess = true;

        try {
            if (trace != null) {
                trace.output(transferSuccess
                        ? "Giao dich thanh cong: " + maskedUserName + " -> " + maskedToAccount
                        : "Giao dich that bai: " + maskedUserName + " -> " + maskedToAccount);
            }
        } catch (Exception ex) {
            log.warn("Khong the cap nhat output trace Langfuse, session={}", sessionId, ex);
        }

        log.info("Hoan tat xu ly giao dich, session={}, ket qua={}", sessionId, transferSuccess);
    }
}
```

---

## 4. Tệp cấu hình `application.yml`

```yaml
# application.yml
langfuse:
  public-key: ${LANGFUSE_PUBLIC_KEY}
  secret-key: ${LANGFUSE_SECRET_KEY}
  host: ${LANGFUSE_HOST:https://cloud.langfuse.com}
  connect-timeout-ms: 5000
  read-timeout-ms: 5000

spring:
  application:
    name: rikkeipay-assistant

logging:
  level:
    com.rikkeipay: INFO
```

**Lưu ý triển khai:**
- Giá trị thật của `LANGFUSE_PUBLIC_KEY` và `LANGFUSE_SECRET_KEY` **không được commit vào Git** — chỉ khai báo qua biến môi trường (`.env` local đã được `.gitignore`, hoặc Secrets Manager/Vault khi deploy production).
- File `application.yml` chỉ chứa placeholder (`${...}`), không chứa giá trị nhạy cảm dạng plain-text.
- Với môi trường production, khuyến nghị tách riêng `application-prod.yml` và inject secret qua hệ thống quản lý secrets tập trung (VD: AWS Secrets Manager, HashiCorp Vault) thay vì biến môi trường thô trên máy chủ.
