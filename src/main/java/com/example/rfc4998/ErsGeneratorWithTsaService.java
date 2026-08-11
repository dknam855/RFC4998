package com.example.rfc4998;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.*;
import org.bouncycastle.tsp.ers.*;

import java.io.ByteArrayOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.util.ArrayList;
import java.util.List;

public class ErsGeneratorWithTsaService {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    // Lựa chọn URL TSA công khai miễn phí để thử nghiệm
    // Bạn có thể đổi sang các URL khác như: http://digicert.com hoặc http://starfieldtech.com
    private static final String TSA_URL = "http://timestamp.comodoca.com/rfc3161";

    public static void main(String[] args) {
        try {
            // =================================================================
            // BƯỚC 1: CHUẨN BỊ CÁC TÀI LIỆU FILE GỐC
            // =================================================================
            String contentA = "Noi dung hop dong kinh te cua khach hang A";
            String contentB = "Thong tin hoa don thanh toan cua khach hang B";
            String contentC = "Ban scan giay phep kinh doanh cua khach hang C";

            List<NamedErsData> fileList = new ArrayList<>();
            fileList.add(new NamedErsData("hop_dong_A.pdf", contentA.getBytes(StandardCharsets.UTF_8)));
            fileList.add(new NamedErsData("hoa_don_B.pdf", contentB.getBytes(StandardCharsets.UTF_8)));
            fileList.add(new NamedErsData("giay_phep_C.pdf", contentC.getBytes(StandardCharsets.UTF_8)));

            // =================================================================
            // BƯỚC 2: KHỞI TẠO BỘ DỰNG CÂY VÀ NẠP CÁC LÁ (LEAVES)
            // =================================================================
            DigestCalculatorProvider digestCalculatorProvider = new JcaDigestCalculatorProviderBuilder().build();
            DigestCalculator digestCalculator = digestCalculatorProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha384));

            ERSArchiveTimeStampGenerator ersGen = new ERSArchiveTimeStampGenerator(digestCalculator);

            for (NamedErsData fileItem : fileList) {
                ersGen.addData(fileItem.ersData);
            }
            System.out.println("[Bước 2] Da nap cac file vao RAM va dung cau truc cay Merkle.");

            // =================================================================
            // BƯỚC 3: TẠO REQUEST VÀ GỬI HTTP POST TRỰC TIẾP LÊN MÁY CHỦ TSA URL
            // =================================================================
            TimeStampRequestGenerator tspReqGen = new TimeStampRequestGenerator();
            tspReqGen.setCertReq(true); // Yêu cầu TSA gửi kèm chứng thư số của họ trong phản hồi
            
            
            
            // Tính toán Root Hash và tạo chuỗi Request nhị phân
            TimeStampRequest tspReq = ersGen.generateTimeStampRequest(tspReqGen);
            System.out.println("[Bước 3] Da tu dong tinh Root Hash va tao chuoi TSP Request.");

            // GỌI THỰC TẾ: Gửi dữ liệu qua Internet lên URL của TSA
            System.out.println("[Bước 3] Dang ket noi va gui Request toi URL TSA: " + TSA_URL);
            TimeStampResponse tspResp = sendTsaRequestViaHttp(TSA_URL, tspReq);
            System.out.println("[Bước 3] Da nhan thanh cong chu ky TSP Token tu Internet!");

            // Kiểm tra trạng thái phản hồi từ máy chủ TSA xem có hợp lệ (Status = 0) không
            tspResp.validate(tspReq); 

            // =================================================================
            // BƯỚC 4: SINH RA DANH SÁCH ARCHIVE TIMESTAMPS CHỨA NHÁNH THU GỌN
            // =================================================================
            List<ERSArchiveTimeStamp> archiveTimeStamps = ersGen.generateArchiveTimeStamps(tspResp);

            // =================================================================
            // BƯỚC 5: ĐÓNG GÓI THÀNH FILE RECORD .ERS RIÊNG BIỆT CHO TỪNG FILE
            // =================================================================
            ERSEvidenceRecordGenerator evGen = new ERSEvidenceRecordGenerator(digestCalculatorProvider);
            List<ERSEvidenceRecord> evidenceRecords = evGen.generate(archiveTimeStamps);

            System.out.println("[Bước 5] Bat dau trich xuat va ghi file .ers vat ly...");
            for (int i = 0; i < fileList.size(); i++) {
                NamedErsData fileItem = fileList.get(i);
                ERSEvidenceRecord individualRecord = evidenceRecords.get(i);

                byte[] ersBinaryData = individualRecord.getEncoded();
                String outputErsPath = fileItem.fileName + ".ers";
                
                try (FileOutputStream fos = new FileOutputStream(outputErsPath)) {
                    fos.write(ersBinaryData);
                }
                System.out.println(" -> Da tao thanh cong: " + outputErsPath + " (" + ersBinaryData.length + " bytes)");
            }

            System.out.println("\n[HOÀN THÀNH] Toan bo cac file .ers duoc ky boi TSA thuc te da luu xuong o dia.");

        } catch (Exception e) {
            System.err.println("[LOI] Quy trinh that bai. Vui long kiem tra ket noi mang hoac URL TSA.");
            e.printStackTrace();
        }
    }

    // HÀM KẾT NỐI MẠNG HTTP POST: Gửi Request chuẩn RFC 3161 và nhận Response từ TSA
    private static TimeStampResponse sendTsaRequestViaHttp(String tsaUrl, TimeStampRequest request) throws Exception {
        byte[] requestBytes = request.getEncoded();

        URL url = new URL(tsaUrl);
        HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        
        // Cấu hình các thông số HTTP Header bắt buộc theo chuẩn RFC 3161
        connection.setDoOutput(true);
        connection.setDoInput(true);
        connection.setRequestMethod("POST");
        connection.setRequestProperty("Content-Type", "application/timestamp-query");
        connection.setRequestProperty("Content-Transfer-Encoding", "binary");
        connection.setConnectTimeout(10000); // 10 giây timeout kết nối
        connection.setReadTimeout(10000);    // 10 giây timeout đọc dữ liệu

        // Gửi mảng byte Request lên máy chủ TSA
        try (OutputStream os = connection.getOutputStream()) {
            os.write(requestBytes);
            os.flush();
        }

        // Kiểm tra mã trạng thái HTTP (Phải là 200 OK)
        int responseCode = connection.getResponseCode();
        if (responseCode != HttpURLConnection.HTTP_OK) {
            throw new IOException("May chu TSA tu choi ket noi. HTTP Code: " + responseCode);
        }

        // Đọc luồng dữ liệu phản hồi (Response) từ máy chủ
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

        // Chuyển đổi mảng byte nhận được thành đối tượng cấu trúc TimeStampResponse của Bouncy Castle
        return new TimeStampResponse(responseBytes);
    }

    private static class NamedErsData {
        String fileName;
        ERSData ersData;

        NamedErsData(String fileName, byte[] content) {
            this.fileName = fileName;
            this.ersData = new ERSByteData(content);
        }
    }
}
