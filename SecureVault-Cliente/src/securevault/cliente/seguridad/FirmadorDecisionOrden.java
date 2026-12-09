package securevault.cliente.seguridad;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.util.Arrays;
import java.util.Objects;
import securevault.comun.dominio.DecisionOrden;
import securevault.comun.dominio.DetalleOrden;
import securevault.comun.dominio.EstadoOrden;
import securevault.comun.dominio.UsuarioId;
import securevault.comun.firma.ContenidoFirmableDecision;

/**
 *
 * @author adair
 */
public final class FirmadorDecisionOrden {

    public byte[] firmar(DetalleOrden detalle, UsuarioId autorizadorId,
            DecisionOrden decision, PrivateKey llavePrivada) throws GeneralSecurityException {
        Objects.requireNonNull(detalle, "El detalle de la orden es obligatorio.");
        Objects.requireNonNull(autorizadorId, "El autorizador es obligatorio.");
        Objects.requireNonNull(decision, "La decisión es obligatoria.");
        if (detalle.getResumen().getEstado() != EstadoOrden.PENDIENTE) {
            throw new IllegalStateException("La orden ya no está pendiente.");
        }
        if (detalle.getResumen().getSolicitanteId().getIdentificadorUsuario()
                == autorizadorId.getIdentificadorUsuario()) {
            throw new IllegalArgumentException("El solicitante no puede decidir sobre su propia orden.");
        }
        if (!(llavePrivada instanceof RSAPrivateKey)) {
            throw new IllegalArgumentException("La firma de la decisión requiere una llave privada RSA.");
        }
        int longitudBits = ((RSAPrivateKey) llavePrivada).getModulus().bitLength();
        if (longitudBits < 2048 || longitudBits > 4096) {
            throw new IllegalArgumentException("La llave privada RSA debe medir entre 2048 y 4096 bits.");
        }
        if (!new VerificadorDetalleOrden().verificar(detalle)) {
            throw new GeneralSecurityException("La firma del solicitante no es válida.");
        }
        byte[] contenidoFirmable = ContenidoFirmableDecision.paraDecision(detalle, autorizadorId, decision);
        try {
            Signature firmador = Signature.getInstance("SHA256withRSA");
            firmador.initSign(llavePrivada);
            firmador.update(contenidoFirmable);
            return firmador.sign();
        } finally {
            Arrays.fill(contenidoFirmable, (byte) 0);
        }
    }
}
