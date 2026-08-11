package com.example.rfc4998;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.ers.ERSByteData;
import org.bouncycastle.tsp.ers.ERSData;
import org.bouncycastle.tsp.ers.ERSEvidenceRecord;
import org.bouncycastle.tsp.ers.ERSArchiveTimeStamp;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.text.SimpleDateFormat;
import java.util.Collection;

public class ErsVerificationService2 {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    public static void main(String[] args) {
        try {
            // =================================================================
            // BƯỚC 1: NẠP FILE GỐC VÀ TỆP .ERS CẦN KIỂM TRA
            // =================================================================
            String contentPresent = "Noi dung hop dong kinh te cua khach hang A";
            byte[] fileBytes = contentPresent.getBytes(StandardCharsets.UTF_8);

            File ersFile = new File("hop_dong_A.pdf.ers");
            if (!ersFile.exists()) {
                System.err.println("[LOI] Khong tim thay file hop_dong_A.pdf.ers. Vui long chay code sinh truoc!");
                return;
            }
            byte[] ersBytes = java.nio.file.Files.readAllBytes(ersFile.toPath());
            System.out.println("[Bước 1] Da nap File goc va tệp Evidence Record (.ers).");

            // =================================================================
            // BƯỚC 2: KHÔI PHỤC CẤU TRÚC EVIDENCE RECORD (RFC 4998)
            // =================================================================
            DigestCalculatorProvider digestCalculatorProvider = new JcaDigestCalculatorProviderBuilder()
                    .setProvider("BC").build();
            
            ERSEvidenceRecord evidenceRecord = new ERSEvidenceRecord(ersBytes, digestCalculatorProvider);

         // =================================================================
            // BƯỚC 3: GIẢI QUYẾT LỖI TYPE MISMATCH - LẤY CHỨNG THƯ TỪ CHAIN CUỐI CÙNG
            // =================================================================
            // 1. Đọc ra mảng tất cả các chuỗi bằng chứng (Chains) có trong file .ers
            org.bouncycastle.asn1.tsp.ArchiveTimeStampChain[] chains = 
                    evidenceRecord.toASN1Structure().getArchiveTimeStampSequence().getArchiveTimeStampChains();
            
            // 2. Lấy chuỗi bằng chứng (Chain) cuối cùng - chính là chuỗi vừa được thêm vào khi Renew
            org.bouncycastle.asn1.tsp.ArchiveTimeStampChain latestChain = chains[chains.length - 1];
            
            // 3. Trích xuất ra mảng các nhãn thời gian nằm trong Chain cuối cùng này
            org.bouncycastle.asn1.tsp.ArchiveTimeStamp[] archiveTimeStamps = latestChain.getArchiveTimestamps();
            
            // 4. Lấy nhãn thời gian mới nhất (Phần tử cuối cùng của Chain mới nhất)
            org.bouncycastle.asn1.tsp.ArchiveTimeStamp latestAsn1TimeStamp = archiveTimeStamps[archiveTimeStamps.length - 1];
            
            // 5. Bọc lại vào lớp tiện ích cao cấp để đọc Token dữ liệu mật mã
            ERSArchiveTimeStamp highLevelTimeStamp = new ERSArchiveTimeStamp(latestAsn1TimeStamp, digestCalculatorProvider);
            org.bouncycastle.tsp.TimeStampToken timeStampToken = highLevelTimeStamp.getTimeStampToken();

            // 6. Trích xuất danh sách chứng thư của nhà cung cấp dịch vụ TSA mới nhất
            Collection<X509CertificateHolder> tsaCerts = timeStampToken.getCertificates().getMatches(null);
            if (tsaCerts.isEmpty()) {
                System.err.println("[LOI] Khong tim thay chung thu cua TSA ben trong file.");
                return;
            }
            X509CertificateHolder tsaCertHolder = tsaCerts.iterator().next();

            // Dựng bộ xác thực chữ ký (Verifier) từ chứng thư mới nhất này
            SignerInformationVerifier verifier = new JcaSimpleSignerInfoVerifierBuilder()
                    .setProvider("BC")
                    .build(tsaCertHolder);

            
         
            // =================================================================
            // BƯỚC 4: SỬA LỖI 3 - CHẠY THUẬT TOÁN ĐỐI SOÁT FILE VÀ CHỮ KÝ SỐ
            // =================================================================
            ERSData targetFile = new ERSByteData(fileBytes);
            System.out.println("[Bước 4] Dang chay giai thuat toán doi soat offline...");
            
                   
            try {
                // HÀM 1: Kiểm tra tính toàn vẹn toán học của file PDF gốc so với bản ghi ERS tổng.
                evidenceRecord.validatePresent(targetFile, new java.util.Date()); 

                // HÀM 2: Kiểm tra tính hợp lệ của chữ ký số mật mã từ nhà cung cấp dịch vụ TSA mới nhất.
                highLevelTimeStamp.validate(verifier);

                System.out.println("\n=========================================================");
                System.out.println(" KẾT QUẢ: XÁC THỰC THÀNH CÔNG! ✅");
                System.out.println(" - Tài liệu gốc đảm bảo vẹn toàn 100%, không bị chỉnh sửa.");
                System.out.println(" - Chuỗi gia hạn bảo vệ và Chữ ký số TSA hoan toan hop le.");
                System.out.println("=========================================================");

                // =================================================================
                // BƯỚC ĐƯỢC THÊM MỚI: LIỆT KÊ TOÀN BỘ THỜI GIAN KÝ VÀ MÃ BĂM TƯƠNG ỨNG (AUDIT TRAIL)
                // Phù hợp cho file .ers có 1 tầng hoặc nhiều tầng gia hạn (Renew)
                // =================================================================
                System.out.println("\n=========================================================");
                System.out.println(" 📊 CHI TIẾT LỊCH SỬ DÒNG THỜI GIAN BẢO QUẢN BẰNG CHỨNG (RFC 4998)");
                System.out.println("=========================================================");
                SimpleDateFormat dateFormat = new SimpleDateFormat("dd/MM/yyyy HH:mm:ss z");
                
                // ÉP BUỘC ĐỊNH DẠNG THEO GIỜ QUỐC TẾ UTC ĐỂ ĐỒNG NHẤT VỚI CHỨNG THƯ TSA
                dateFormat.setTimeZone(java.util.TimeZone.getTimeZone("UTC"));
                
                int layerCount = 1;
                // Vòng lặp duyệt qua tất cả các Chain (Lớp gia hạn) có trong file nhị phân .ers
                for (int i = 0; i < chains.length; i++) {
                    org.bouncycastle.asn1.tsp.ArchiveTimeStamp[] layerTimeStamps = chains[i].getArchiveTimestamps();
                    
                    // Duyệt qua tất cả các nhãn thời gian nằm trong từng Chain
                    for (int j = 0; j < layerTimeStamps.length; j++) {
                        org.bouncycastle.asn1.tsp.ArchiveTimeStamp currentAsn1Ts = layerTimeStamps[j];
                        
                        // Bọc vào lớp tiện ích ERS để khai thác thông tin Token
                        ERSArchiveTimeStamp currentErsTs = new ERSArchiveTimeStamp(currentAsn1Ts, digestCalculatorProvider);
                        TimeStampToken currentToken = currentErsTs.getTimeStampToken();
                        
                        // 1. Trích xuất thời gian xác thực gốc được ký mã hóa bảo vệ bởi TSA
                        java.util.Date genTime = currentToken.getTimeStampInfo().getGenTime();
                        
                        // 2. Trích xuất tên đơn vị chứng thực thời gian (TSA Subject)
                        Collection<X509CertificateHolder> certCollection = currentToken.getCertificates().getMatches(null);
                        String tsaName = "Khong ro danh tinh TSA";
                        if (!certCollection.isEmpty()) {
                            tsaName = certCollection.iterator().next().getSubject().toString();
                        }
                        
                        // 3. XỬ LÝ AN TOÀN TRÍCH XUẤT MÃ BĂM (FIX NULL POINTER EXCEPTION CHO ĐA TẦNG)
                        String layerHashHex = "";
                        org.bouncycastle.asn1.tsp.PartialHashtree[] partialTrees = currentAsn1Ts.getReducedHashTree();
                        
                        if (partialTrees != null && partialTrees.length > 0) {
                            // TẦNG CÓ CẤU TRÚC CÂY: Trích xuất các nút băm anh em trong nhóm đầu tiên
                            byte[][] values = partialTrees[0].getValues();
                            if (values != null && values.length > 0) {
                                layerHashHex = org.bouncycastle.util.encoders.Hex.toHexString(values[0]);
                            } else {
                                // Phòng vệ nếu cấu trúc mảng values rỗng bên trong
                                byte[] rawLayerHash = currentToken.getTimeStampInfo().getMessageImprintDigest();
                                layerHashHex = org.bouncycastle.util.encoders.Hex.toHexString(rawLayerHash);
                            }
                        } else {
                            // TẦNG GIA HẠN RENEW HOẶC TẦNG TỐI GIẢN (Cây băm thu gọn trả về null):
                            // Trích xuất trực tiếp mã băm của Token cũ được máy chủ TSA bảo vệ trong lõi Message Imprint
                            byte[] rawLayerHash = currentToken.getTimeStampInfo().getMessageImprintDigest();
                            layerHashHex = org.bouncycastle.util.encoders.Hex.toHexString(rawLayerHash);
                        }

                        // 4. IN THÔNG TIN TỪNG TẦNG BẢO VỆ RA CONSOLE
                        System.out.println("👉 [TẦNG BẢO VỆ SỐ " + layerCount + "]");
                        System.out.println("  - Đơn vị đóng dấu (TSA)  : " + tsaName);
                        System.out.println("  - Thời gian xác thực gốc : " + dateFormat.format(genTime));
                        
                        if (layerCount == 1) {
                            System.out.println("  - Đối tượng được băm     : FILE DỮ LIỆU GỐC (PDF)");
                            System.out.println("  - Mã băm nút anh em (Hex): " + layerHashHex);
                        } else {
                            System.out.println("  - Đối tượng được băm     : CHỮ KÝ TSA CỦA TẦNG TRƯỚC ĐÓ (GIA HẠN RENEW)");
                            System.out.println("  - Mã băm chứng cứ cũ(Hex): " + layerHashHex);
                        }
                        System.out.println("---------------------------------------------------------");
                        
                        layerCount++;
                    }
                }
                System.out.println(" KẾT THÚC BÁO CÁO KIỂM TOÁN TÀI LIỆU.");
                System.out.println("=========================================================\n");

            } catch (org.bouncycastle.tsp.ers.ERSException e) {
                System.out.println("\n=========================================================");
                System.out.println(" KẾT QUẢ: XÁC THỰC THẤT BẠI! ❌");
                System.out.println(" - Noi dung tài lieu da bi thay doi hoac chu ky khong khop.");
                System.out.println(" - Chi tiet loi: " + e.getMessage());
                System.out.println("=========================================================");
            }


        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
