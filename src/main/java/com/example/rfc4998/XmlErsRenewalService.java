package com.example.rfc4998;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.util.encoders.Base64;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.Security;

public class XmlErsRenewalService {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    // URL máy chủ TSA mới sử dụng để ký gia hạn đè lên hệ thống cũ (Ví dụ: DigiCert)
    private static final String NEW_TSA_URL = "http://timestamp.comodoca.com/rfc3161";

    public static void main(String[] args) {
        try {
            // =================================================================
            // BƯỚC 1: ĐỌC VÀ PHÂN TÍCH FILE XML CŨ (KHÔNG CẦN FILE PDF GỐC)
            // =================================================================
            File oldXmlFile = new File("hop_dong_A.pdf.ers.renewed.xml");
            if (!oldXmlFile.exists()) {
                System.err.println("[LOI] Khong tim thay file XML cu. Vui long chay code sinh truoc!");
                return;
            }

            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(true);
            DocumentBuilder builder = factory.newDocumentBuilder();
            Document doc = builder.parse(oldXmlFile);

            System.out.println("[Bước 1] Da nap file XML bang chung cũ vao RAM.");

            // =================================================================
            // BƯỚC 2: TRÍCH XUẤT TOKEN CŨ VÀ TÍNH TOÁN MÃ BĂM GIA HẠN
            // =================================================================
            // Tìm tất cả các thẻ nhãn thời gian hiện có trong file XML
            NodeList timeStampNodes = doc.getElementsByTagNameNS("urn:ietf:params:xml:ns:keyprov:ers", "ArchiveTimeStamp");
            int currentTSAs = timeStampNodes.getLength();
            
            // Lấy nhãn thời gian ngoài cùng hiện tại làm nguyên liệu bảo vệ
            Element latestXmlTimeStamp = (Element) timeStampNodes.item(currentTSAs - 1);
            String tokenBase64Str = latestXmlTimeStamp.getElementsByTagNameNS("urn:ietf:params:xml:ns:keyprov:ers", "TimeStampToken").item(0).getTextContent().trim();
            
            // Giải mã chuỗi Base64 từ XML về mảng byte nhị phân thô
            byte[] oldTsaTokenBytes = Base64.decode(tokenBase64Str);

            // Tiến hành băm chuỗi nhị phân của chữ ký số cũ bằng SHA-256
            DigestCalculator digestCalculator = new JcaDigestCalculatorProviderBuilder()
                    .build().get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));
            digestCalculator.getOutputStream().write(oldTsaTokenBytes);
            byte[] hashOfOldToken = digestCalculator.getDigest();

            System.out.println("[Bước 2] Da trich xuat va bam chu ky TSA cu thanh cong.");

            // =================================================================
            // BƯỚC 3: XIN CHỮ KÝ DẤU THỜI GIAN MỚI TỪ INTERNET (RFC 3161)
            // =================================================================
            TimeStampRequestGenerator tspReqGen = new TimeStampRequestGenerator();
            tspReqGen.setCertReq(true);
            
            // Điểm mấu chốt: Chuỗi Request gửi đi lúc này chứa mã băm của CHỮ KÝ CŨ, chứ không phải của file PDF
            TimeStampRequest tspReq = tspReqGen.generate(NISTObjectIdentifiers.id_sha256, hashOfOldToken);
            
            System.out.println("[Bước 3] Dang ket noi toi URL TSA moi de gia han: " + NEW_TSA_URL);
            TimeStampResponse tspResp = sendTsaRequestViaHttp(NEW_TSA_URL, tspReq);
            tspResp.validate(tspReq);
            System.out.println("[Bước 3] Da nhan thanh cong chu ky moi vao bo nho.");

            // Trích xuất chuỗi mã hóa Base64 của Token mới nhận về từ TSA
            byte[] newTsaTokenBytes = tspResp.getTimeStampToken().getEncoded();
            String newTsaTokenBase64 = Base64.toBase64String(newTsaTokenBytes);
            String oldTokenHashBase64 = Base64.toBase64String(hashOfOldToken);

            // =================================================================
            // BƯỚC 4: DỰNG CẤU TRÚC THẺ XML MỚI THEO QUY CHUẨN RFC 6283
            // =================================================================
            // Tạo các thẻ XML mới bằng bộ DOM API chuẩn của Java để tránh lỗi cú pháp text
            String ns = "urn:ietf:params:xml:ns:keyprov:ers";
            
            Element newArchiveTimeStamp = doc.createElementNS(ns, "ArchiveTimeStamp");
            
            Element newPartialHashtree = doc.createElementNS(ns, "PartialHashtree");
            Element newDigestValue = doc.createElementNS(ns, "DigestValue");
            // Thẻ DigestValue của tầng mới chứa mã băm Base64 của TOKEN CŨ
            newDigestValue.setTextContent(oldTokenHashBase64);
            newPartialHashtree.appendChild(newDigestValue);
            
            Element newTimeStampToken = doc.createElementNS(ns, "TimeStampToken");
            newTimeStampToken.setAttribute("Encoding", "http://etsi.org");
            newTimeStampToken.setTextContent("\n                    " + newTsaTokenBase64 + "\n                ");
            
            newArchiveTimeStamp.appendChild(newPartialHashtree);
            newArchiveTimeStamp.appendChild(newTimeStampToken);

            // Tìm thẻ mẹ <ArchiveTimeStampChain> để chèn thẻ mới nối tiếp vào cuối chuỗi
            Node archiveTimeStampChain = doc.getElementsByTagNameNS(ns, "ArchiveTimeStampChain").item(0);
            archiveTimeStampChain.appendChild(newArchiveTimeStamp);

            System.out.println("[Bước 4] Da tao va chen the <ArchiveTimeStamp> moi vao cau truc DOM.");

            // =================================================================
            // BƯỚC 5: XUẤT THÀNH FILE XML MỚI (.RENEWED.XML)
            // =================================================================
            TransformerFactory transformerFactory = TransformerFactory.newInstance();
            Transformer transformer = transformerFactory.newTransformer();
            transformer.setOutputProperty(OutputKeys.INDENT, "yes"); // Tự động căn lề thụt đầu dòng trực quan
            transformer.setOutputProperty("{http://apache.org}indent-amount", "    ");
            
            DOMSource source = new DOMSource(doc);
            String outputXmlPath = "hop_dong_A.pdf.ers.renewed2.xml";
            
            try (FileOutputStream fos = new FileOutputStream(outputXmlPath)) {
                StreamResult result = new StreamResult(fos);
                transformer.transform(source, result);
            }

            System.out.println("\n=========================================================");
            System.out.println(" GIA HẠN XML RFC 6283 THÀNH CÔNG! ✅");
            System.out.println(" - Tệp tin kết quả: " + outputXmlPath);
            System.out.println(" - Số tầng bảo vệ hiện tại trong file XML: " + (currentTSAs + 1));
            System.out.println("=========================================================");

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // Hàm gọi API HTTP truyền nhận gói dữ liệu mạng nhị phân giữ nguyên từ các bước trước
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
