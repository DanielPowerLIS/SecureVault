package securevault.cliente.seguridad;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.SignatureException;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Objects;
import securevault.comun.dominio.DetalleOrden;
import securevault.comun.dominio.ResumenOrden;
import securevault.comun.firma.ContenidoFirmableOrden;

/**
 *
 * @author adair
 */
public final class VerificadorDetalleOrden {

    public boolean verificar(DetalleOrden detalle) throws GeneralSecurityException {
        Objects.requireNonNull(detalle, "El detalle de la orden es obligatorio.");
        byte[] publicaCodificada = detalle.getLlavePublicaSolicitanteDer();
        byte[] firmaSolicitante = detalle.getFirmaSolicitante();
        byte[] contenidoFirmable = null;
        try {
            RSAPublicKey publica = (RSAPublicKey) KeyFactory.getInstance("RSA")
                    .generatePublic(new X509EncodedKeySpec(publicaCodificada));
            int longitudBits = publica.getModulus().bitLength();
            if (longitudBits < 2048 || longitudBits > 4096
                    || !publica.getModulus().testBit(0)
                    || publica.getPublicExponent().bitLength() < 2
                    || !publica.getPublicExponent().testBit(0)
                    || publica.getPublicExponent().compareTo(publica.getModulus()) >= 0
                    || firmaSolicitante.length != (longitudBits + 7) / 8) {
                return false;
            }
            ResumenOrden resumen = detalle.getResumen();
            contenidoFirmable = ContenidoFirmableOrden.paraRegistroConDocumentos(
                    resumen.getSolicitanteId(), resumen.getMonto(), resumen.getBeneficiario(),
                    resumen.getDescripcion(), detalle.getDocumentos());
            Signature verificador = Signature.getInstance("SHA256withRSA");
            verificador.initVerify(publica);
            verificador.update(contenidoFirmable);
            try {
                return verificador.verify(firmaSolicitante);
            } catch (SignatureException firmaInvalida) {
                return false;
            }
        } finally {
            Arrays.fill(publicaCodificada, (byte) 0);
            Arrays.fill(firmaSolicitante, (byte) 0);
            if (contenidoFirmable != null) {
                Arrays.fill(contenidoFirmable, (byte) 0);
            }
        }
    }
}
