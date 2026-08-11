package com.example.rfc4998;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.*;
import org.bouncycastle.tsp.ers.*;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.Security;

public class ErsRenewalService {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    // Sử dụng một URL TSA thứ hai để giả lập việc máy chủ cũ hết hạn, cần ký đè bằng hệ thống TSA mới
    // (Lượt trước bạn dùng Apple, lượt này ta đổi sang dịch vụ của một hãng khác như freetsa hoặc địa phương)
    private static final String NEW_TSA_URL = "http://timestamp.comodoca.com/rfc3161";

    public static void main(String[] args) {
        try {
            // =================================================================
            // BƯỚC 1: NẠP TỆP .ERS CŨ ĐANG SẮP HẾT HẠN (KHÔNG CẦN FILE PDF GỐC)
            // =================================================================
            File oldErsFile = new File("hop_dong_A.pdf.ers");
            if (!oldErsFile.exists()) {
                System.err.println("[LOI] Khong tim thay file bang chung cu. Vui long chay code sinh truoc!");
                return;
            }
            byte[] oldErsBytes = java.nio.file.Files.readAllBytes(oldErsFile.toPath());
            System.out.println("[Bước 1] Da nạp thành công file .ers cũ (" + oldErsBytes.length + " bytes).");

            DigestCalculatorProvider digestProvider = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
            ERSEvidenceRecord oldEvidenceRecord = new ERSEvidenceRecord(oldErsBytes, digestProvider);

         // =================================================================
            // BƯỚC 2: TỰ ĐỘNG BĂM CHỮ KÝ CŨ VÀ KHỞI TẠO RENEW REQUEST
            // =================================================================
            TimeStampRequestGenerator tspReqGen = new TimeStampRequestGenerator();
            tspReqGen.setCertReq(true);

            // SỬA LỖI 1: Hàm generateTimeStampRenewalRequest chính thức yêu cầu 2 tham số.
            // Tham số thứ 2 là BigInteger nonce (Mã số dùng 1 lần để chống tấn công phát lại), truyền null nếu test.
            java.math.BigInteger nonce = java.math.BigInteger.valueOf(System.currentTimeMillis());
            TimeStampRequest renewalRequest = oldEvidenceRecord.generateTimeStampRenewalRequest(tspReqGen, nonce);
            System.out.println("[Bước 2] Da tu dong tao chuoi Renewal Request dung chuan RFC 4998.");

            // =================================================================
            // BƯỚC 3: GỬI HTTP POST LÊN MÁY CHỦ TSA MỚI QUA INTERNET
            // =================================================================
            System.out.println("[Bước 3] Dang goi den URL TSA moi de lay chu ky de len: " + NEW_TSA_URL);
            TimeStampResponse newTspResp = sendTsaRequestViaHttp(NEW_TSA_URL, renewalRequest);
            System.out.println("[Bước 3] Da nhan thanh cong chu ky moi tu may chu TSA vao RAM.");

            // =================================================================
            // BƯỚC 4: SỬA LỖI 2 - GHI NỐI TIẾP CHỮ KÝ MỚI VÀO CHUỖI FILE .ERS
            // =================================================================
            // SỬA LỖI 2: Sử dụng chính xác hàm .renewTimeStamp(tspResp) theo Javadoc
            // Hàm này sinh ra một thực thể ERSEvidenceRecord mới đã được nối thêm chữ ký số bảo vệ
            ERSEvidenceRecord renewedEvidenceRecord = oldEvidenceRecord.renewTimeStamp(newTspResp);
            
            // Xuất ra mảng byte nhị phân mới sau khi đã được bổ sung chữ ký số
            byte[] renewedErsBytes = renewedEvidenceRecord.getEncoded();
            
            String outputRenewedPath = "hop_dong_A.pdf.renewed.ers";
            try (FileOutputStream fos = new FileOutputStream(outputRenewedPath)) {
                fos.write(renewedErsBytes);
            }

            System.out.println("\n=========================================================");
            System.out.println(" GIA HẠN THÀNH CÔNG! ✅");
            System.out.println(" - Tệp tin mới: " + outputRenewedPath);
            System.out.println(" - Dung lượng file sau khi ghi them chu ky: " + renewedErsBytes.length + " bytes");
            System.out.println("=========================================================");

        } catch (Exception e) {
            System.err.println("[LOI] Quy trinh gia han that bai.");
            e.printStackTrace();
        }
    }

    // Hàm gọi API Http truyền nhận mảng byte nhị phân dữ liệu
    private static TimeStampResponse sendTsaRequestViaHttp(String tsaUrl, TimeStampRequest request) throws Exception {
        byte[] requestBytes = request.getEncoded();
        URL url = new URL(tsaUrl);
        HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        
        connection.setDoOutput(true);
        connection.setDoInput(true);
        connection.setRequestMethod("POST");
        connection.setRequestProperty("Content-Type", "application/timestamp-query");
        connection.setRequestProperty("Content-Transfer-Encoding", "binary");
        connection.setConnectTimeout(15000);
        connection.setReadTimeout(15000);

        try (OutputStream os = connection.getOutputStream()) {
            os.write(requestBytes);
            os.flush();
        }

        int responseCode = connection.getResponseCode();
        if (responseCode != HttpURLConnection.HTTP_OK) {
            throw new java.io.IOException("May chu TSA tu choi ket noi. HTTP Code: " + responseCode);
        }

        byte[] responseBytes;
        try (InputStream is = connection.getInputStream(); 
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            int bytesRead;
            while ((bytesRead = is.read(buffer)) != -1) {
                baos.write(buffer, 0, bytesRead);
            }
            responseBytes = baos.toByteArray();
        }

        return new TimeStampResponse(responseBytes);
    }
}
