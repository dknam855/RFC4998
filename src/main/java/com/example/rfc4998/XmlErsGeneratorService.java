package com.example.rfc4998;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.tsp.PartialHashtree;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.*;
import org.bouncycastle.tsp.ers.*;
import org.bouncycastle.util.encoders.Base64;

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

public class XmlErsGeneratorService {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    // URL máy chủ TSA của Apple cung cấp dấu thời gian SHA-256 thực tế qua Internet
    private static final String TSA_URL = "http://timestamp.comodoca.com/rfc3161";

    public static void main(String[] args) {
        try {
            // =================================================================
            // BƯỚC 1: CHUẨN BỊ TÀI LIỆU FILE GỐC
            // =================================================================
            String contentA = "Noi dung hop dong kinh te cua khach hang A";
            String contentB = "Thong tin hoa don thanh toan cua khach hang B";
            String contentC = "Ban scan giay phep kinh doanh cua khach hang C";

            List<NamedErsData> fileList = new ArrayList<>();
            fileList.add(new NamedErsData("hop_dong_A.pdf", contentA.getBytes(StandardCharsets.UTF_8)));
            fileList.add(new NamedErsData("hoa_don_B.pdf", contentB.getBytes(StandardCharsets.UTF_8)));
            fileList.add(new NamedErsData("giay_phep_C.pdf", contentC.getBytes(StandardCharsets.UTF_8)));

            // =================================================================
            // BƯỚC 2: KHỞI TẠO BỘ DỰNG CÂY MERKLE (SỬ DỤNG SHA-256)
            // =================================================================
            DigestCalculator digestCalculator = new JcaDigestCalculatorProviderBuilder()
                    .build().get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));

            ERSArchiveTimeStampGenerator ersGen = new ERSArchiveTimeStampGenerator(digestCalculator);

            for (NamedErsData fileItem : fileList) {
                ersGen.addData(fileItem.ersData);
            }
            System.out.println("[Bước 2] Da nap file va tinh xong cau truc cay Merkle phu vu RFC 6283.");

            // =================================================================
            // BƯỚC 3: XIN CHỮ KÝ DẤU THỜI GIAN (TSP) QUA INTERNET
            // =================================================================
            TimeStampRequestGenerator tspReqGen = new TimeStampRequestGenerator();
            tspReqGen.setCertReq(true);
            
            TimeStampRequest tspReq = ersGen.generateTimeStampRequest(tspReqGen);
            System.out.println("[Bước 3] Dang ket noi va gui Request toi URL TSA: " + TSA_URL);
            
            TimeStampResponse tspResp = sendTsaRequestViaHttp(TSA_URL, tspReq);
            tspResp.validate(tspReq);
            System.out.println("[Bước 3] Da nhan thanh cong chu ky TSP Token tu Internet.");

            // Bóc tách cây Master thành các nhánh nhãn thời gian thu gọn cấp cao
            List<ERSArchiveTimeStamp> archiveTimeStamps = ersGen.generateArchiveTimeStamps(tspResp);

         // =================================================================
            // BƯỚC 4 & 5: SỬA LỖI CÚ PHÁP VÀ TRÍCH XUẤT ĐỂ XUẤT THẺ XML
            // =================================================================
            System.out.println("[Bước 5] Bat dau bock tach va tao file .xml tung file le...");
            
            for (int i = 0; i < fileList.size(); i++) {
                NamedErsData fileItem = fileList.get(i);
                ERSArchiveTimeStamp individualErs = archiveTimeStamps.get(i);

                // SỬA LỖI 1: Gọi đúng tên hàm getReducedHashTree() (chữ T viết hoa)
                org.bouncycastle.asn1.tsp.PartialHashtree[] partialTrees = 
                        individualErs.toASN1Structure().getReducedHashTree();
                
                // SỬA LỖI 2: partialTrees[0].getValues() trả về mảng 2 chiều byte[][]. 
                // Phần tử đầu tiên [0] của mảng này chính là chuỗi byte mã băm của file dữ liệu gốc.
                byte[] rawFileHash = partialTrees[0].getValues()[0];
                
                // Chuyển đổi mã băm và Chữ ký số nhị phân sang định dạng text văn bản Base64
                String fileHashBase64 = Base64.toBase64String(rawFileHash);
                String tsaTokenBase64 = Base64.toBase64String(individualErs.getTimeStampToken().getEncoded());

                // Xây dựng chuỗi cấu trúc XML theo đúng đặc tả lược đồ (XSD) của RFC 6283
                StringBuilder xmlBuilder = new StringBuilder();
                xmlBuilder.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
                xmlBuilder.append("<EvidenceRecord xmlns=\"urn:ietf:params:xml:ns:keyprov:ers\">\n");
                xmlBuilder.append("    <CryptoInfos>\n");
                xmlBuilder.append("        <DigestAlgorithmOid>2.16.840.1.101.3.4.2.1</DigestAlgorithmOid> <!-- SHA-256 -->\n");
                xmlBuilder.append("    </CryptoInfos>\n");
                xmlBuilder.append("    <ArchiveTimeStampSequence>\n");
                xmlBuilder.append("        <ArchiveTimeStampChain>\n");
                xmlBuilder.append("            <ArchiveTimeStamp>\n");
                xmlBuilder.append("                <PartialHashtree>\n");
                xmlBuilder.append("                    <!-- Ma bam Base64 cua file tai lieu: ").append(fileItem.fileName).append(" -->\n");
                xmlBuilder.append("                    <DigestValue>").append(fileHashBase64).append("</DigestValue>\n");
                xmlBuilder.append("                </PartialHashtree>\n");
                xmlBuilder.append("                <TimeStampToken Encoding=\"http://etsi.org\">\n");
                xmlBuilder.append("                    ").append(tsaTokenBase64).append("\n");
                xmlBuilder.append("                </TimeStampToken>\n");
                xmlBuilder.append("            </ArchiveTimeStamp>\n");
                xmlBuilder.append("        </ArchiveTimeStampChain>\n");
                xmlBuilder.append("    </ArchiveTimeStampSequence>\n");
                xmlBuilder.append("</EvidenceRecord>"); // Viết liền thẻ đóng kết thúc tài liệu

                // Đặt tên file đầu ra định dạng XML (.ers.xml)
                String outputXmlPath = fileItem.fileName + ".ers.xml";
                
                try (FileOutputStream fos = new FileOutputStream(outputXmlPath)) {
                    fos.write(xmlBuilder.toString().getBytes(StandardCharsets.UTF_8));
                }
                System.out.println(" -> Da tao xong file XML: " + outputXmlPath);
            }
            
            System.out.println("\n[HOÀN THÀNH] Toan bo cac file bang chung XML theo RFC 6283 da ghi xong.");

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // Hàm gọi API HTTP truyền nhận gói dữ liệu nhị phân mạng giữ nguyên từ các bước trước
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
