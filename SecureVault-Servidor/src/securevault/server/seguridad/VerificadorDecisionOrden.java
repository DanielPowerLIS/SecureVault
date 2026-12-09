package securevault.server.seguridad;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.SignatureException;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Objects;
import securevault.comun.dominio.DecisionOrden;
import securevault.comun.dominio.DetalleOrden;
import securevault.comun.dominio.ResumenOrden;
import securevault.comun.dominio.UsuarioId;
import securevault.comun.firma.ContenidoFirmableDecision;

/**
 *
 * @author adair
 */
public final class VerificadorDecisionOrden {

    public boolean verificarFirmas(DetalleOrden detalle, UsuarioId autorizadorId,
            DecisionOrden decision, byte[] publicaAutorizadorDer,
            byte[] firmaAutorizador) throws GeneralSecurityException {
        Objects.requireNonNull(detalle, "El detalle de la orden es obligatorio.");
        Objects.requireNonNull(autorizadorId, "El autorizador es obligatorio.");
        Objects.requireNonNull(decision, "La decisión es obligatoria.");
        ResumenOrden resumen = detalle.getResumen();
        if (resumen.getSolicitanteId().getIdentificadorUsuario()
                == autorizadorId.getIdentificadorUsuario()) {
            return false;
        }
        byte[] publicaSolicitante = detalle.getLlavePublicaSolicitanteDer();
        byte[] firmaSolicitante = detalle.getFirmaSolicitante();
        try {
            if (!new VerificadorFirmaOrden().verificarRegistroConDocumentos(
                    resumen.getSolicitanteId(), resumen.getMonto(), resumen.getBeneficiario(),
                    resumen.getDescripcion(), detalle.getDocumentos(), publicaSolicitante, firmaSolicitante)) {
                return false;
            }
        } finally {
            Arrays.fill(publicaSolicitante, (byte) 0);
            Arrays.fill(firmaSolicitante, (byte) 0);
        }
        if (firmaAutorizador == null || firmaAutorizador.length < 256 || firmaAutorizador.length > 512
                || publicaAutorizadorDer == null || publicaAutorizadorDer.length == 0
                || publicaAutorizadorDer.length > 1024) {
            return false;
        }
        byte[] copiaPublicaAutorizador = publicaAutorizadorDer.clone();
        byte[] copiaFirmaAutorizador = firmaAutorizador.clone();
        byte[] contenidoFirmable = null;
        try {
            RSAPublicKey publica = (RSAPublicKey) KeyFactory.getInstance("RSA")
                    .generatePublic(new X509EncodedKeySpec(copiaPublicaAutorizador));
            int longitudBits = publica.getModulus().bitLength();
            if (longitudBits < 2048 || longitudBits > 4096
                    || !publica.getModulus().testBit(0)
                    || publica.getPublicExponent().bitLength() < 2
                    || !publica.getPublicExponent().testBit(0)
                    || publica.getPublicExponent().compareTo(publica.getModulus()) >= 0
                    || copiaFirmaAutorizador.length != (longitudBits + 7) / 8) {
                return false;
            }
            contenidoFirmable = ContenidoFirmableDecision.paraDecision(detalle, autorizadorId, decision);
            Signature verificador = Signature.getInstance("SHA256withRSA");
            verificador.initVerify(publica);
            verificador.update(contenidoFirmable);
            try {
                return verificador.verify(copiaFirmaAutorizador);
            } catch (SignatureException firmaInvalida) {
                return false;
            }
        } finally {
            Arrays.fill(copiaPublicaAutorizador, (byte) 0);
            Arrays.fill(copiaFirmaAutorizador, (byte) 0);
            if (contenidoFirmable != null) {
                Arrays.fill(contenidoFirmable, (byte) 0);
            }
        }
    }
}
