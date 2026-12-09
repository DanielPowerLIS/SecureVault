package securevault.cliente.seguridad;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.util.Arrays;
import java.util.List;
import securevault.comun.dominio.Beneficiario;
import securevault.comun.dominio.Descripcion;
import securevault.comun.dominio.DocumentoRespaldo;
import securevault.comun.dominio.DocumentosRespaldo;
import securevault.comun.dominio.Monto;
import securevault.comun.dominio.UsuarioId;
import securevault.comun.firma.ContenidoFirmableOrden;

/**
 *
 * @author adair
 */
public final class FirmadorOrden {

    private static final String ALGORITMO_FIRMA = "SHA256withRSA";
    private static final int MINIMO_RSA_BITS = 2048;
    private static final int MAXIMO_RSA_BITS = 4096;

    public byte[] firmarRegistro(
            UsuarioId solicitanteId,
            Monto monto,
            Beneficiario beneficiario,
            Descripcion descripcion,
            DocumentoRespaldo documento,
            PrivateKey llavePrivada) throws GeneralSecurityException {

        validarLlavePrivada(llavePrivada);

        byte[] contenidoFirmable = ContenidoFirmableOrden.paraRegistro(
                solicitanteId, monto, beneficiario, descripcion, documento);

        return firmarContenido(contenidoFirmable, llavePrivada);
    }

    public byte[] firmarRegistroConDocumentos(
            UsuarioId solicitanteId,
            Monto monto,
            Beneficiario beneficiario,
            Descripcion descripcion,
            DocumentosRespaldo documentos,
            PrivateKey llavePrivada) throws GeneralSecurityException {

        validarLlavePrivada(llavePrivada);
        byte[] contenidoFirmable = ContenidoFirmableOrden.paraRegistroConDocumentos(
                solicitanteId, monto, beneficiario, descripcion, documentos);
        return firmarContenido(contenidoFirmable, llavePrivada);
    }

    private byte[] firmarContenido(byte[] contenidoFirmable, PrivateKey llavePrivada)
            throws GeneralSecurityException {
        try {
            Signature firmador = Signature.getInstance(ALGORITMO_FIRMA);
            firmador.initSign(llavePrivada);
            firmador.update(contenidoFirmable);
            return firmador.sign();
        } finally {
            Arrays.fill(contenidoFirmable, (byte) 0);
        }
    }

    public byte[] firmarRegistroV2(
            UsuarioId solicitanteId,
            Monto monto,
            Beneficiario beneficiario,
            Descripcion descripcion,
            List<DocumentoRespaldo> documentos,
            PrivateKey llavePrivada) throws GeneralSecurityException {

        validarLlavePrivada(llavePrivada);

        byte[] contenidoFirmable = ContenidoFirmableOrden.paraRegistroV2(
                solicitanteId, monto, beneficiario, descripcion, documentos);

        try {
            Signature firmador = Signature.getInstance(ALGORITMO_FIRMA);
            firmador.initSign(llavePrivada);
            firmador.update(contenidoFirmable);
            return firmador.sign();
        } finally {
            Arrays.fill(contenidoFirmable, (byte) 0);
        }
    }

    private static void validarLlavePrivada(PrivateKey llavePrivada) {
        if (!(llavePrivada instanceof RSAPrivateKey)) {
            throw new IllegalArgumentException(
                    "Se requiere la llave privada RSA del usuario.");
        }

        RSAPrivateKey llaveRsa = (RSAPrivateKey) llavePrivada;
        int longitudBits = llaveRsa.getModulus().bitLength();
        if (longitudBits < MINIMO_RSA_BITS || longitudBits > MAXIMO_RSA_BITS) {
            throw new IllegalArgumentException(
                    "La llave privada RSA debe medir entre 2048 y 4096 bits.");
        }
    }
}
