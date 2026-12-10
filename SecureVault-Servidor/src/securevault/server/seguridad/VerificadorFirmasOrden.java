/**
 *
 * @author daniel
 */
package securevault.server.seguridad;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.SignatureException;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Objects;
import securevault.comun.dominio.Beneficiario;
import securevault.comun.dominio.DecisionOrden;
import securevault.comun.dominio.Descripcion;
import securevault.comun.dominio.DetalleOrden;
import securevault.comun.dominio.DocumentoRespaldo;
import securevault.comun.dominio.DocumentosRespaldo;
import securevault.comun.dominio.Monto;
import securevault.comun.dominio.ResumenOrden;
import securevault.comun.dominio.UsuarioId;
import securevault.comun.firma.ContenidoFirmableDecision;
import securevault.comun.firma.ContenidoFirmableOrden;

 public final class VerificadorFirmasOrden {

    private static final String ALGORITMO_FIRMA = "SHA256withRSA";
    private static final int MINIMO_RSA_BITS = 2048;
    private static final int MAXIMO_RSA_BITS = 4096;
    private static final int MAXIMO_LLAVE_PUBLICA_BYTES = 1024;
    private static final int MAXIMO_FIRMA_BYTES = MAXIMO_RSA_BITS / 8;

    public boolean verificarRegistro(
            UsuarioId solicitanteId,
            Monto monto,
            Beneficiario beneficiario,
            Descripcion descripcion,
            DocumentoRespaldo documento,
            byte[] llavePublicaDer,
            byte[] firmaSolicitante) throws GeneralSecurityException {
        RSAPublicKey llavePublica = prepararVerificacion(
                llavePublicaDer, firmaSolicitante);
        if (llavePublica == null) {
            return false;
        }
        byte[] contenido = ContenidoFirmableOrden.paraRegistro(
                solicitanteId, monto, beneficiario, descripcion, documento);
        return verificarContenido(contenido, llavePublica, firmaSolicitante);
    }

    public boolean verificarRegistroConDocumentos(
            UsuarioId solicitanteId,
            Monto monto,
            Beneficiario beneficiario,
            Descripcion descripcion,
            DocumentosRespaldo documentos,
            byte[] llavePublicaDer,
            byte[] firmaSolicitante) throws GeneralSecurityException {
        RSAPublicKey llavePublica = prepararVerificacion(
                llavePublicaDer, firmaSolicitante);
        if (llavePublica == null) {
            return false;
        }
        byte[] contenido = ContenidoFirmableOrden.paraRegistroConDocumentos(
                solicitanteId, monto, beneficiario, descripcion, documentos);
        return verificarContenido(contenido, llavePublica, firmaSolicitante);
    }

         public boolean verificarDecision(
            DetalleOrden detalle,
            UsuarioId autorizadorId,
            DecisionOrden decision,
            byte[] llavePublicaAutorizadorDer,
            byte[] firmaAutorizador) throws GeneralSecurityException {
        Objects.requireNonNull(detalle, "El detalle de la orden es obligatorio.");
        Objects.requireNonNull(autorizadorId, "El autorizador es obligatorio.");
        Objects.requireNonNull(decision, "La decisión es obligatoria.");
        ResumenOrden resumen = detalle.getResumen();
        if (resumen.getSolicitanteId().getIdentificadorUsuario()
                == autorizadorId.getIdentificadorUsuario()) {
            return false;
        }

        byte[] llaveSolicitante = detalle.getLlavePublicaSolicitanteDer();
        byte[] firmaSolicitante = detalle.getFirmaSolicitante();
        try {
            if (!verificarRegistroConDocumentos(
                    resumen.getSolicitanteId(), resumen.getMonto(),
                    resumen.getBeneficiario(), resumen.getDescripcion(),
                    detalle.getDocumentos(), llaveSolicitante, firmaSolicitante)) {
                return false;
            }
        } finally {
            limpiar(llaveSolicitante);
            limpiar(firmaSolicitante);
        }

        byte[] firmaCopia = firmaAutorizador == null
                ? null : firmaAutorizador.clone();
        byte[] llaveCopia = llavePublicaAutorizadorDer == null
                ? null : llavePublicaAutorizadorDer.clone();
        byte[] contenido = null;
        try {
            RSAPublicKey llavePublica = prepararVerificacion(llaveCopia, firmaCopia);
            if (llavePublica == null) {
                return false;
            }
            contenido = ContenidoFirmableDecision.paraDecision(
                    detalle, autorizadorId, decision);
            return verificarContenido(contenido, llavePublica, firmaCopia);
        } finally {
            limpiar(llaveCopia);
            limpiar(firmaCopia);
            limpiar(contenido);
        }
    }

    private RSAPublicKey prepararVerificacion(
            byte[] llavePublicaDer, byte[] firma)
            throws GeneralSecurityException {
        if (firma == null || firma.length == 0
                || firma.length > MAXIMO_FIRMA_BYTES) {
            return null;
        }
        RSAPublicKey llavePublica = cargarLlavePublica(llavePublicaDer);
        int tamanoEsperado = (llavePublica.getModulus().bitLength() + 7) / 8;
        return firma.length == tamanoEsperado ? llavePublica : null;
    }

    private boolean verificarContenido(
            byte[] contenido,
            RSAPublicKey llavePublica,
            byte[] firma) throws GeneralSecurityException {
        try {
            Signature verificador = Signature.getInstance(ALGORITMO_FIRMA);
            verificador.initVerify(llavePublica);
            verificador.update(contenido);
            try {
                return verificador.verify(firma);
            } catch (SignatureException firmaInvalida) {
                return false;
            }
        } finally {
            limpiar(contenido);
        }
    }

    private static RSAPublicKey cargarLlavePublica(byte[] llavePublicaDer)
            throws GeneralSecurityException {
        if (llavePublicaDer == null || llavePublicaDer.length == 0
                || llavePublicaDer.length > MAXIMO_LLAVE_PUBLICA_BYTES) {
            throw new GeneralSecurityException(
                    "El tamaño de la llave pública registrada no es válido.");
        }
        RSAPublicKey llavePublica = (RSAPublicKey) KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(llavePublicaDer));
        int bits = llavePublica.getModulus().bitLength();
        if (bits < MINIMO_RSA_BITS || bits > MAXIMO_RSA_BITS
                || !llavePublica.getModulus().testBit(0)
                || llavePublica.getPublicExponent().bitLength() < 2
                || !llavePublica.getPublicExponent().testBit(0)
                || llavePublica.getPublicExponent().compareTo(
                        llavePublica.getModulus()) >= 0) {
            throw new GeneralSecurityException(
                    "La llave pública RSA registrada no es válida.");
        }
        return llavePublica;
    }

    private static void limpiar(byte[] datos) {
        if (datos != null) {
            Arrays.fill(datos, (byte) 0);
        }
    }
}
