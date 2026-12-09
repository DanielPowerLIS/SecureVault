package securevault.server.seguridad;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.SignatureException;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.List;
import securevault.comun.dominio.Beneficiario;
import securevault.comun.dominio.Descripcion;
import securevault.comun.dominio.DocumentoRespaldo;
import securevault.comun.dominio.Monto;
import securevault.comun.dominio.UsuarioId;
import securevault.comun.firma.ContenidoFirmableOrden;

/**
 *
 * @author adair
 */
public final class VerificadorFirmaOrden {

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

        if (firmaSolicitante == null || firmaSolicitante.length == 0
                || firmaSolicitante.length > MAXIMO_FIRMA_BYTES) {
            return false;
        }

        RSAPublicKey llavePublica = cargarLlavePublica(llavePublicaDer);
        int tamanoFirmaEsperado = (llavePublica.getModulus().bitLength() + 7) / 8;
        if (firmaSolicitante.length != tamanoFirmaEsperado) {
            return false;
        }

        byte[] contenidoFirmable = ContenidoFirmableOrden.paraRegistro(
                solicitanteId, monto, beneficiario, descripcion, documento);

        try {
            Signature verificador = Signature.getInstance(ALGORITMO_FIRMA);
            verificador.initVerify(llavePublica);
            verificador.update(contenidoFirmable);

            try {
                return verificador.verify(firmaSolicitante);
            } catch (SignatureException firmaInvalida) {
                return false;
            }
        } finally {
            Arrays.fill(contenidoFirmable, (byte) 0);
        }
    }

    public boolean verificarRegistroV2(
            UsuarioId solicitanteId,
            Monto monto,
            Beneficiario beneficiario,
            Descripcion descripcion,
            List<DocumentoRespaldo> documentos,
            byte[] llavePublicaDer,
            byte[] firmaSolicitante) throws GeneralSecurityException {

        if (firmaSolicitante == null || firmaSolicitante.length == 0
                || firmaSolicitante.length > MAXIMO_FIRMA_BYTES) {
            return false;
        }

        RSAPublicKey llavePublica = cargarLlavePublica(llavePublicaDer);
        int tamanoFirmaEsperado = (llavePublica.getModulus().bitLength() + 7) / 8;
        if (firmaSolicitante.length != tamanoFirmaEsperado) {
            return false;
        }

        byte[] contenidoFirmable = ContenidoFirmableOrden.paraRegistroV2(
                solicitanteId, monto, beneficiario, descripcion, documentos);

        try {
            Signature verificador = Signature.getInstance(ALGORITMO_FIRMA);
            verificador.initVerify(llavePublica);
            verificador.update(contenidoFirmable);

            try {
                return verificador.verify(firmaSolicitante);
            } catch (SignatureException firmaInvalida) {
                return false;
            }
        } finally {
            Arrays.fill(contenidoFirmable, (byte) 0);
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

        int longitudBits = llavePublica.getModulus().bitLength();
        if (longitudBits < MINIMO_RSA_BITS || longitudBits > MAXIMO_RSA_BITS
                || !llavePublica.getModulus().testBit(0)
                || llavePublica.getPublicExponent().bitLength() < 2
                || !llavePublica.getPublicExponent().testBit(0)) {
            throw new GeneralSecurityException(
                    "La llave pública RSA registrada no es válida.");
        }

        return llavePublica;
    }
}
