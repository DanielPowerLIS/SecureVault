package securevault.cliente.seguridad;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;

/**
 *
 * @author adair
 */
public final class GeneradorLlavesUsuario {

    private static final int TAMANO_LLAVE_RSA_BITS = 2048;

    public KeyPair generarParLlaves() throws GeneralSecurityException {
        KeyPairGenerator generadorRsa =
                KeyPairGenerator.getInstance("RSA");

        generadorRsa.initialize(
                TAMANO_LLAVE_RSA_BITS,
                new SecureRandom());

        return generadorRsa.generateKeyPair();
    }
}
