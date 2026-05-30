import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.util.Scanner;

public class FileEncryptor {

    private static final String ALGORITHM = "AES";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int KEY_SIZE = 256;
    private static final int IV_SIZE_BYTES = 12; // Standard for AES-GCM
    private static final int TAG_BIT_LENGTH = 128;

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        System.out.println("--- Secure File Encryptor/Decryptor (AES-256 GCM) ---");
        System.out.println("1. Encrypt a File");
        System.out.println("2. Decrypt a File");
        System.out.print("Choose an option (1-2): ");
        
        int choice = scanner.nextInt();
        scanner.nextLine(); // Clear newline buffer

        try {
            if (choice == 1) {
                System.out.print("Enter the path of the file to encrypt: ");
                String inputPath = scanner.nextLine();
                File inputFile = new File(inputPath);

                if (!inputFile.exists()) {
                    System.out.println("Error: File not found.");
                    return;
                }

                // Generate a fresh key and save it for future decryption
                SecretKey secretKey = generateKey();
                saveKey(secretKey, "secret.key");

                File encryptedFile = new File(inputFile.getParent(), "encrypted_" + inputFile.getName());
                encryptFile(secretKey, inputFile, encryptedFile);
                
                System.out.println("\nSUCCESS!");
                System.out.println("Encrypted file saved as: " + encryptedFile.getAbsolutePath());
                System.out.println("Secret key saved as     : secret.key (KEEP THIS SAFE!)");

            } else if (choice == 2) {
                System.out.print("Enter the path of the encrypted file: ");
                String inputPath = scanner.nextLine();
                File inputFile = new File(inputPath);

                System.out.print("Enter the path of the 'secret.key' file: ");
                String keyPath = scanner.nextLine();
                File keyFile = new File(keyPath);

                if (!inputFile.exists() || !keyFile.exists()) {
                    System.out.println("Error: File or Key missing.");
                    return;
                }

                SecretKey secretKey = loadKey(keyFile);
                
                // Remove the "encrypted_" prefix for the output file
                String outputName = inputFile.getName().replace("encrypted_", "decrypted_");
                File decryptedFile = new File(inputFile.getParent(), outputName);

                decryptFile(secretKey, inputFile, decryptedFile);
                System.out.println("\nSUCCESS!");
                System.out.println("Decrypted file saved as: " + decryptedFile.getAbsolutePath());
            } else {
                System.out.println("Invalid option.");
            }
        } catch (Exception e) {
            System.err.println("\nAn error occurred during the cryptographic operation: " + e.getMessage());
            e.printStackTrace();
        } finally {
            scanner.close();
        }
    }

    // Generates a cryptographically strong 256-bit AES key
    private static SecretKey generateKey() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance(ALGORITHM);
        keyGen.init(KEY_SIZE, new SecureRandom());
        return keyGen.generateKey();
    }

    // Saves the raw key bytes to a file
    private static void saveKey(SecretKey key, String filePath) throws Exception {
        try (FileOutputStream fos = new FileOutputStream(filePath)) {
            fos.write(key.getEncoded());
        }
    }

    // Loads the raw key bytes from a file
    private static SecretKey loadKey(File keyFile) throws Exception {
        byte[] keyBytes = Files.readAllBytes(keyFile.toPath());
        return new SecretKeySpec(keyBytes, ALGORITHM);
    }

    // Encrypts the source file using AES-GCM
    private static void encryptFile(SecretKey key, File inputFile, File outputFile) throws Exception {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        
        // Generate a random Initialization Vector (IV) for uniqueness
        byte[] iv = new byte[IV_SIZE_BYTES];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);
        GCMParameterSpec spec = new GCMParameterSpec(TAG_BIT_LENGTH, iv);
        
        cipher.init(Cipher.ENCRYPT_MODE, key, spec);

        try (FileInputStream fis = new FileInputStream(inputFile);
             FileOutputStream fos = new FileOutputStream(outputFile)) {
            
            // Step 1: Write the IV at the very beginning of the encrypted file
            fos.write(iv);
            
            // Step 2: Encrypt data chunk by chunk to prevent OutOfMemory errors on large files
            byte[] buffer = new byte[4096];
            int bytesRead;
            while ((bytesRead = fis.read(buffer)) != -1) {
                byte[] output = cipher.update(buffer, 0, bytesRead);
                if (output != null) {
                    fos.write(output);
                }
            }
            
            // Step 3: Write final ciphertext blocks and authentication tag
            byte[] finalOutput = cipher.doFinal();
            if (finalOutput != null) {
                fos.write(finalOutput);
            }
        }
    }

    // Decrypts the source file using AES-GCM
    private static void decryptFile(SecretKey key, File inputFile, File outputFile) throws Exception {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);

        try (FileInputStream fis = new FileInputStream(inputFile);
             FileOutputStream fos = new FileOutputStream(outputFile)) {
            
            // Step 1: Read the IV back from the beginning of the encrypted file
            byte[] iv = new byte[IV_SIZE_BYTES];
            int ivBytesRead = fis.read(iv);
            if (ivBytesRead != IV_SIZE_BYTES) {
                throw new IllegalArgumentException("Invalid file format: Missing Initialization Vector.");
            }
            
            GCMParameterSpec spec = new GCMParameterSpec(TAG_BIT_LENGTH, iv);
            cipher.init(Cipher.DECRYPT_MODE, key, spec);

            // Step 2: Decrypt the remainder of the file in chunks
            byte[] buffer = new byte[4096];
            int bytesRead;
            while ((bytesRead = fis.read(buffer)) != -1) {
                byte[] output = cipher.update(buffer, 0, bytesRead);
                if (output != null) {
                    fos.write(output);
                }
            }
            
            // Step 3: Verify the GCM authentication tag. Throws exception if data was tampered with.
            byte[] finalOutput = cipher.doFinal();
            if (finalOutput != null) {
                fos.write(finalOutput);
            }
        }
    }
}