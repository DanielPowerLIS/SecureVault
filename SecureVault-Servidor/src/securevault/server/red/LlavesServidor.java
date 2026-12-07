package securevault.server.red;

import java.security.PrivateKey;
import java.util.Objects;
import securevault.comun.cifrado.FirmadorHmac;

/**
 *
 * @author Gabriel Hernández Martínez
 */
public final class LlavesServidor {

    private static final String MENSAJE_FIRMADOR_NULO = "El firmador HMAC es obligatorio";
    private static final String MENSAJE_LLAVE_NULA = "La llave privada del servidor es obligatoria";

    private final FirmadorHmac firmador;
    private final PrivateKey llavePrivada;

    /**
     * Guarda el firmador HMAC compartido con el proxy y la llave privada RSA del servidor.
     */
    public LlavesServidor(FirmadorHmac firmador, PrivateKey llavePrivada) {
        this.firmador = Objects.requireNonNull(firmador, MENSAJE_FIRMADOR_NULO);
        this.llavePrivada = Objects.requireNonNull(llavePrivada, MENSAJE_LLAVE_NULA);
    }

    public FirmadorHmac getFirmador() {
        return firmador;
    }

    public PrivateKey getLlavePrivada() {
        return llavePrivada;
    }
}
