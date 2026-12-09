package securevault.server.pruebas;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import securevault.comun.cifrado.ExcepcionCifrado;
import securevault.comun.dominio.Folio;
import securevault.comun.dominio.UsuarioId;
import securevault.server.seguridad.CifradorDatosOrden;
import securevault.server.seguridad.CifradorDatosOrden.Campo;
import securevault.server.seguridad.ConfiguracionCifradoOrden;

/**
 *
 * @author adair
 */
public final class PruebaCifradoDatosOrden {

    private static int pruebasCorrectas;

    public static void main(String[] args) throws Exception {
        Folio folio = new Folio(17);
        UsuarioId solicitante = new UsuarioId(7);
        byte[] descripcionOriginal =
                "Compra ficticia de materiales".getBytes(StandardCharsets.UTF_8);

        try (CifradorDatosOrden cifrador =
                ConfiguracionCifradoOrden.cargarCifrador()) {

            comprobar("Llave de almacenamiento cargada", true);

            byte[] descripcionCifrada = cifrador.cifrarCampo(
                    folio, solicitante, Campo.DESCRIPCION, descripcionOriginal);
            comprobar("Formato con IV y etiqueta GCM correcto",
                    descripcionCifrada.length == descripcionOriginal.length + 28);

            byte[] descripcionRecuperada = cifrador.descifrarCampo(
                    folio, solicitante, Campo.DESCRIPCION, descripcionCifrada);
            try {
                comprobar("Descripción original recuperada",
                        Arrays.equals(descripcionOriginal, descripcionRecuperada));
            } finally {
                Arrays.fill(descripcionRecuperada, (byte) 0);
            }

            byte[] segundoCifrado = cifrador.cifrarCampo(
                    folio, solicitante, Campo.DESCRIPCION, descripcionOriginal);
            comprobar("Nuevo cifrado con IV diferente",
                    !Arrays.equals(descripcionCifrada, segundoCifrado));

            byte[] contenidoAlterado = descripcionCifrada.clone();
            contenidoAlterado[12] ^= 1;
            esperarRechazo("Contenido alterado rechazado", cifrador,
                    folio, solicitante, Campo.DESCRIPCION, contenidoAlterado);

            esperarRechazo("Folio distinto rechazado", cifrador,
                    new Folio(18), solicitante, Campo.DESCRIPCION, descripcionCifrada);

            esperarRechazo("Solicitante distinto rechazado", cifrador,
                    folio, new UsuarioId(8), Campo.DESCRIPCION, descripcionCifrada);

            esperarRechazo("Cambio de campo rechazado", cifrador,
                    folio, solicitante, Campo.BENEFICIARIO, descripcionCifrada);

            // Una instancia nueva vuelve a leer el mismo archivo de llave.
            try (CifradorDatosOrden recargado =
                    ConfiguracionCifradoOrden.cargarCifrador()) {

                byte[] recuperadaTrasRecarga = recargado.descifrarCampo(
                        folio, solicitante, Campo.DESCRIPCION, descripcionCifrada);
                try {
                    comprobar("Datos recuperados tras recargar la llave",
                            Arrays.equals(descripcionOriginal, recuperadaTrasRecarga));
                } finally {
                    Arrays.fill(recuperadaTrasRecarga, (byte) 0);
                }
            }

            System.out.println("PRUEBA COMPLETADA CORRECTAMENTE: "
                    + pruebasCorrectas + " comprobaciones.");
            System.out.println("Sin conexión a MySQL ni modificación del archivo de llave.");
        } finally {
            Arrays.fill(descripcionOriginal, (byte) 0);
        }
    }

    private static void esperarRechazo(
            String nombrePrueba,
            CifradorDatosOrden cifrador,
            Folio folio,
            UsuarioId solicitante,
            Campo campo,
            byte[] contenidoCifrado) {

        try {
            byte[] contenidoInesperado = cifrador.descifrarCampo(
                    folio, solicitante, campo, contenidoCifrado);
            Arrays.fill(contenidoInesperado, (byte) 0);
        } catch (ExcepcionCifrado esperada) {
            comprobar(nombrePrueba, true);
            return;
        }
        throw new AssertionError("Falló: " + nombrePrueba);
    }

    private static void comprobar(String nombrePrueba, boolean resultadoEsperado) {
        if (!resultadoEsperado) {
            throw new AssertionError("Falló: " + nombrePrueba);
        }
        pruebasCorrectas++;
        System.out.println(pruebasCorrectas + ". " + nombrePrueba + ".");
    }
}

