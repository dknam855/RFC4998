package com.example.rfc4998;

import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.util.encoders.Base64;
import org.bouncycastle.util.encoders.Hex;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.text.SimpleDateFormat;
import java.util.Collection;

public class XmlErsVerificationService {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    public static void main(String[] args) {
        try {
            // =================================================================
            // BƯỚC 1: NẠP FILE GỐC VÀ ĐỌC FILE CẤU TRÚC XML (.ERS.XML)
            // =================================================================
            String contentPresent = "Noi dung hop dong kinh te cua khach hang A";
            byte[] fileBytes = contentPresent.getBytes(StandardCharsets.UTF_8);

            File xmlFile = new File("hop_dong_A.pdf.ers.renewed2.xml");
            if (!xmlFile.exists()) {
                System.err.println("[LOI] Khong tim thay file bang chung XML. Vui long chay code sinh truoc!");
                return;
            }

            System.out.println("[Bước 1] Da nap File goc va tep bang chung XML.");

            // =================================================================
            // BƯỚC 2: PHÂN TÍCH CÚ PHÁP FILE XML VÀ TRÍCH XUẤT TẦNG DỮ LIỆU
            // =================================================================
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(true);
            DocumentBuilder builder = factory.newDocumentBuilder();
            Document doc = builder.parse(xmlFile);

            NodeList timeStampNodes = doc.getElementsByTagNameNS("urn:ietf:params:xml:ns:keyprov:ers", "ArchiveTimeStamp");
            int totalTSAs = timeStampNodes.getLength();
            System.out.println("[Bước 2] Phat hien he thong co tong cong: " + totalTSAs + " tang chu ky so (TSA).");

            // 1. LUÔN LẤY TẦNG CHỮ KÝ NGOÀI CÙNG (MỚI NHẤT) ĐỂ KIỂM TRA MẬT MÃ HỌC CỦA CHỨNG THƯ TSA
            Element latestXmlTimeStamp = (Element) timeStampNodes.item(totalTSAs - 1);
            String tokenBase64Str = latestXmlTimeStamp.getElementsByTagNameNS("urn:ietf:params:xml:ns:keyprov:ers", "TimeStampToken").item(0).getTextContent().trim();
            byte[] decodedTsaTokenBytes = Base64.decode(tokenBase64Str);

            // 2. LUÔN LẤY TẦNG CHỮ KÝ ĐẦU TIÊN (ITEM 0 - TRONG LÕI CÙNG) ĐỂ TRÍCH XUẤT MÃ BĂM FILE PDF
            Element rootXmlTimeStamp = (Element) timeStampNodes.item(0);
            String digestValueStr = rootXmlTimeStamp.getElementsByTagNameNS("urn:ietf:params:xml:ns:keyprov:ers", "DigestValue").item(0).getTextContent().trim();
            byte[] decodedFileHashInXml = Base64.decode(digestValueStr);

            // =================================================================
            // BƯỚC 3: KHỞI TẠO BỘ TÍNH TOÁN BĂM ĐỂ ĐỐI SOÁT TOÁN HỌC
            // =================================================================
            DigestCalculatorProvider digestCalcProvider = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
            DigestCalculator digestCalculator = digestCalcProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));

            // Sử dụng trực tiếp digestCalculator để băm mảng byte của file PDF hiện tại
            digestCalculator.getOutputStream().write(fileBytes);
            byte[] currentFileHash = digestCalculator.getDigest();
            
            System.out.println(" -> Ma bam SHA-256 cua file PDF hien tai: " + Hex.toHexString(currentFileHash));

            // =================================================================
            // BƯỚC 4: DỰNG BỘ XÁC THỰC CHỮ KÝ SỐ (VERIFIER) CHO TSA MỚI NHẤT
            // =================================================================
            TimeStampToken timeStampToken = new TimeStampToken(new org.bouncycastle.cms.CMSSignedData(decodedTsaTokenBytes));

            Collection<X509CertificateHolder> tsaCerts = timeStampToken.getCertificates().getMatches(null);
            if (tsaCerts.isEmpty()) {
                System.err.println("[LOI] Khong tim thay chung thu cua TSA trong file XML.");
                return;
            }
            X509CertificateHolder tsaCertHolder = tsaCerts.iterator().next();

            SignerInformationVerifier verifier = new JcaSimpleSignerInfoVerifierBuilder()
                    .setProvider("BC")
                    .build(tsaCertHolder);

            // =================================================================
            // BƯỚC 5: ĐỐI SOÁT CHÉO TOÀN DIỆN VÀ LIST LỊCH SỬ DÒNG THỜI GIAN KÝ
            // =================================================================
            System.out.println("[Bước 5] Dang chay quy trinh kiem tra chuoi bang chung...");
            boolean isDataValid = true;

            try {
                // 1. Kiểm tra tính hợp lệ mật mã học của chữ ký số TSA mới nhất trên nút gốc
                timeStampToken.validate(verifier);
                System.out.println(" -> Chuyen muc kiem tra chu ky mat ma TSA ngoai cung: HOP LE.");

                // 2. Đối soát toán học: Kiểm tra xem mã băm file PDF hiện tại có trùng với mã băm lưu trong file XML không
                if (!java.util.Arrays.equals(currentFileHash, decodedFileHashInXml)) {
                    isDataValid = false;
                    System.err.println(" -> [SAI LECH] Ma bam file hien tai khong khop voi du lieu trong file XML.");
                } else {
                    System.out.println(" -> Doi soat toan hoc ma bam file PDF: TRUNG KHOP ven toan.");
                }

                // 3. XỬ LÝ CASE ĐA TẦNG TSA: Dò ngược chuỗi mắt xích từ ngoài vào trong
                if (totalTSAs > 1) {
                    System.out.println(" -> Tien hanh kiem tra moi quan he chuoi noi tiep giua cac TSA cu...");
                    for (int i = totalTSAs - 1; i > 0; i--) {
                        Element currentLayer = (Element) timeStampNodes.item(i);
                        Element innerLayer = (Element) timeStampNodes.item(i - 1);

                        String innerTokenStr = innerLayer.getElementsByTagNameNS("urn:ietf:params:xml:ns:keyprov:ers", "TimeStampToken").item(0).getTextContent().trim();
                        byte[] innerTokenBytes = Base64.decode(innerTokenStr);

                        // Tính mã băm của Token cũ bên trong
                        digestCalculator.getOutputStream().write(innerTokenBytes);
                        byte[] innerTokenHash = digestCalculator.getDigest();

                        // Đọc mã băm mà thẻ XML tầng ngoài cam kết bảo vệ cho tầng trong
                        String upperDigestValue = currentLayer.getElementsByTagNameNS("urn:ietf:params:xml:ns:keyprov:ers", "DigestValue").item(0).getTextContent().trim();
                        byte[] upperExpectedHash = Base64.decode(upperDigestValue);

                        if (!java.util.Arrays.equals(innerTokenHash, upperExpectedHash)) {
                            isDataValid = false;
                            System.err.println(" -> [DUT GAY] Chuoi mat xich gia han tai tang thu " + (i + 1) + " bi sai lech.");
                            break;
                        }
                    }
                    if (isDataValid) {
                        System.out.println(" -> Chuoi xac thuc noi tiep mat xich giua cac TSA: HOAN TOAN KHOP.");
                    }
                }

                // =================================================================
                // LIỆT KÊ TOÀN BỘ THỜI GIAN KÝ VÀ MÃ BĂM TƯƠNG ỨNG TỪNG TẦNG
                // =================================================================
                System.out.println("\n=========================================================");
                System.out.println(" 📊 CHI TIẾT LỊCH SỬ DÒNG THỜI GIAN BẢO QUẢN BẰNG CHỨNG");
                System.out.println("=========================================================");
                SimpleDateFormat dateFormat = new SimpleDateFormat("dd/MM/yyyy HH:mm:ss z");

                for (int i = 0; i < totalTSAs; i++) {
                    Element xmlTimeStamp = (Element) timeStampNodes.item(i);
                    String digestValueBase64 = xmlTimeStamp.getElementsByTagNameNS("urn:ietf:params:xml:ns:keyprov:ers", "DigestValue").item(0).getTextContent().trim();
                    String tokenBase64 = xmlTimeStamp.getElementsByTagNameNS("urn:ietf:params:xml:ns:keyprov:ers", "TimeStampToken").item(0).getTextContent().trim();
                    
                    byte[] tsaBytes = Base64.decode(tokenBase64);
                    byte[] hashInXmlBytes = Base64.decode(digestValueBase64);

                    TimeStampToken tokenObj = new TimeStampToken(new org.bouncycastle.cms.CMSSignedData(tsaBytes));
                    java.util.Date tsaSigningTime = tokenObj.getTimeStampInfo().getGenTime();

                    Collection<X509CertificateHolder> certs = tokenObj.getCertificates().getMatches(null);
                    String tsaSubject = "Khong ro danh tinh TSA";
                    if (!certs.isEmpty()) 
                    {
                    	tsaSubject = certs.iterator().next().getSubject().toString();
                    }
                    System.out.println("👉 [TẦNG BẢO VỆ SỐ " + (i + 1) + "]");
                    System.out.println("  - Đơn vị đóng dấu (TSA)  : " + tsaSubject);
                    System.out.println("  - Thời gian xác thực gốc : " + dateFormat.format(tsaSigningTime));
                    if (i == 0) 
                    {
                    	System.out.println("  - Đối tượng được băm     : FILE DỮ LIỆU GỐC (PDF)");
                    } else 
                    {
                    	System.out.println("  - Đối tượng được băm     : CHỮ KÝ TSA CỦA TẦNG " + i);
                    }
                    System.out.println("  - Giá trị mã băm (Hex)   : " + Hex.toHexString(hashInXmlBytes));
                    System.out.println("---------------------------------------------------------");
                  }
	                	// ĐƯA RA KẾT LUẬN TỔNG THỂ
	                	if (isDataValid) 
	                	{
	                		System.out.println(" KẾT QUẢ XÁC THỰC TỔNG THỂ: THÀNH CÔNG! ✅");
	                		System.out.println(" - Toàn bộ dữ liệu cấu trúc XML hop le, chuoi bang chung toan ven.");
	                		System.out.println("=========================================================\n");} 
	                	else 
	                	{
	                		throw new Exception("Toan ven du lieu mat ma that bai.");
	                	}
                	
                	} 
            catch (Exception e) 
            {
            	System.out.println("\n=========================================================");
            	System.out.println(" KẾT QUẢ XÁC THỰC TỔNG THỂ: THẤT BẠI! ❌");System.err.println(" - Chi tiet loi: " + e.getMessage());
            	System.out.println("=========================================================\n");
            }
           }
        	catch (Exception e) 
        		{e.printStackTrace();
            }}}