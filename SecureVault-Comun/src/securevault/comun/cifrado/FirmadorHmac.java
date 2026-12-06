package securevault.comun.cifrado;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Objects;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 *
 * @author Gabriel Hernández Martínez
 */
public final class FirmadorHmac {

    public static final String VARIABLE_PSK = "SECUREVAULT_PSK";
    public static final String VARIABLE_ACCESS_KEY_ID = "SECUREVAULT_ACCESS_KEY_ID";

    private static final String ALGORITMO = "HmacSHA256";
    private static final String MENSAJE_ID_NULO = "Falta la variable de entorno " + VARIABLE_ACCESS_KEY_ID;
    private static final String MENSAJE_PSK_NULA = "Falta la variable de entorno " + VARIABLE_PSK;

    private final byte[] accessKeyId;
    private final SecretKeySpec llave;

    /**
     * Guarda el Access Key ID y la llave compartida con la que se firma.
     */
    public FirmadorHmac(String accessKeyId, byte[] psk) {
        // TODO: validar
        this.accessKeyId = Objects.requireNonNull(accessKeyId, MENSAJE_ID_NULO).getBytes(StandardCharsets.UTF_8);
        this.llave = new SecretKeySpec(Objects.requireNonNull(psk, MENSAJE_PSK_NULA), ALGORITMO);
    }

    /**
     * Crea el firmador con el Access Key ID y la llave de las variables de entorno.
     */
    public static FirmadorHmac desdeVariablesEntorno() {
        String accessKeyId = System.getenv(VARIABLE_ACCESS_KEY_ID);
        String psk = Objects.requireNonNull(System.getenv(VARIABLE_PSK), MENSAJE_PSK_NULA);
        return new FirmadorHmac(accessKeyId, Base64.getDecoder().decode(psk));
    }

    public byte[] getAccessKeyId() {
        return accessKeyId.clone();
    }

    /**
     * Calcula la firma del Access Key ID junto con el contenido.
     */
    public byte[] firmar(byte[] contenido) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(ALGORITMO);
        mac.init(llave);
        mac.update(accessKeyId);
        return mac.doFinal(contenido);
    }

    /**
     * Revisa que el Access Key ID y la firma recibidos coincidan con los propios.
     */
    public boolean verificar(byte[] accessKeyIdRecibido, byte[] contenido, byte[] firma) throws GeneralSecurityException {
        boolean esMismoId = MessageDigest.isEqual(accessKeyId, accessKeyIdRecibido);
        boolean esMismaFirma = MessageDigest.isEqual(firmar(contenido), firma);
        return esMismoId && esMismaFirma;
    }
}
