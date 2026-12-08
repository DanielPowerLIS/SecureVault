package securevault.server.pruebas;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Arrays;
import securevault.comun.dominio.Beneficiario;
import securevault.comun.dominio.Descripcion;
import securevault.comun.dominio.DocumentoRespaldo;
import securevault.comun.dominio.Monto;
import securevault.comun.dominio.UsuarioId;
import securevault.comun.firma.ContenidoFirmableOrden;
import securevault.server.seguridad.VerificadorFirmaOrden;

/**
 *
 * @author adair
 */
public final class PruebaVerificadorFirmaOrden {

    private static int pruebasCorrectas;

    public static void main(String[] args) throws GeneralSecurityException {
        UsuarioId solicitante = new UsuarioId(7);
        Monto monto = new Monto("120.00");
        Beneficiario beneficiario = new Beneficiario("Proveedor de prueba");
        Descripcion descripcion = new Descripcion("Compra de materiales");
        DocumentoRespaldo documento = new DocumentoRespaldo(
                "respaldo.txt", "text/plain",
                "Documento de prueba".getBytes(StandardCharsets.UTF_8));

        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(2048);
        KeyPair llavesPrueba = generador.generateKeyPair();
        byte[] publicaDer = llavesPrueba.getPublic().getEncoded();

        // Generamos una firma de referencia con la API de Java.
        byte[] contenido = ContenidoFirmableOrden.paraRegistro(
                solicitante, monto, beneficiario, descripcion, documento);
        byte[] firma;
        try {
            Signature firmador = Signature.getInstance("SHA256withRSA");
            firmador.initSign(llavesPrueba.getPrivate());
            firmador.update(contenido);
            firma = firmador.sign();
        } finally {
            Arrays.fill(contenido, (byte) 0);
        }

        VerificadorFirmaOrden verificador = new VerificadorFirmaOrden();

        comprobar("Orden original aceptada", verificador.verificarRegistro(
                solicitante, monto, beneficiario, descripcion, documento,
                publicaDer, firma));

        comprobar("Monto alterado rechazado", !verificador.verificarRegistro(
                solicitante, new Monto("121.00"), beneficiario, descripcion,
                documento, publicaDer, firma));

        comprobar("Beneficiario alterado rechazado", !verificador.verificarRegistro(
                solicitante, monto, new Beneficiario("Otro proveedor"), descripcion,
                documento, publicaDer, firma));

        comprobar("Descripción alterada rechazada", !verificador.verificarRegistro(
                solicitante, monto, beneficiario, new Descripcion("Otra compra"),
                documento, publicaDer, firma));

        comprobar("Solicitante distinto rechazado", !verificador.verificarRegistro(
                new UsuarioId(8), monto, beneficiario, descripcion,
                documento, publicaDer, firma));

        DocumentoRespaldo contenidoAlterado = new DocumentoRespaldo(
                documento.getNombreArchivo(), documento.getTipoMime(),
                "Documento modificado".getBytes(StandardCharsets.UTF_8));
        comprobar("Contenido del documento alterado rechazado",
                !verificador.verificarRegistro(solicitante, monto, beneficiario,
                        descripcion, contenidoAlterado, publicaDer, firma));

        DocumentoRespaldo nombreAlterado = new DocumentoRespaldo(
                "otro.txt", documento.getTipoMime(), documento.getContenidoArchivo());
        comprobar("Nombre del documento alterado rechazado",
                !verificador.verificarRegistro(solicitante, monto, beneficiario,
                        descripcion, nombreAlterado, publicaDer, firma));

        DocumentoRespaldo mimeAlterado = new DocumentoRespaldo(
                documento.getNombreArchivo(), "application/octet-stream",
                documento.getContenidoArchivo());
        comprobar("Tipo MIME alterado rechazado", !verificador.verificarRegistro(
                solicitante, monto, beneficiario, descripcion, mimeAlterado,
                publicaDer, firma));

        byte[] firmaAlterada = firma.clone();
        firmaAlterada[0] ^= 1;
        comprobar("Firma alterada rechazada", !verificador.verificarRegistro(
                solicitante, monto, beneficiario, descripcion, documento,
                publicaDer, firmaAlterada));

        KeyPair otrasLlaves = generador.generateKeyPair();
        comprobar("Pública de otro usuario rechazada", !verificador.verificarRegistro(
                solicitante, monto, beneficiario, descripcion, documento,
                otrasLlaves.getPublic().getEncoded(), firma));

        comprobar("Firma truncada rechazada", !verificador.verificarRegistro(
                solicitante, monto, beneficiario, descripcion, documento,
                publicaDer, Arrays.copyOf(firma, firma.length - 1)));

        comprobar("Firma ausente rechazada", !verificador.verificarRegistro(
                solicitante, monto, beneficiario, descripcion, documento,
                publicaDer, null));

        boolean publicaInvalidaRechazada = false;
        try {
            verificador.verificarRegistro(solicitante, monto, beneficiario,
                    descripcion, documento, new byte[]{1, 2, 3}, firma);
        } catch (GeneralSecurityException esperada) {
            publicaInvalidaRechazada = true;
        }
        comprobar("Pública con formato inválido rechazada", publicaInvalidaRechazada);

        comprobar("Monto equivalente aceptado", verificador.verificarRegistro(
                solicitante, new Monto("120.0"), beneficiario, descripcion,
                documento, publicaDer, firma));

        System.out.println("PRUEBA COMPLETADA CORRECTAMENTE: "
                + pruebasCorrectas + " comprobaciones.");
    }

    private static void comprobar(String nombrePrueba, boolean resultadoEsperado) {
        if (!resultadoEsperado) {
            throw new AssertionError("Falló: " + nombrePrueba);
        }
        pruebasCorrectas++;
        System.out.println(pruebasCorrectas + ". " + nombrePrueba + ".");
    }
}

