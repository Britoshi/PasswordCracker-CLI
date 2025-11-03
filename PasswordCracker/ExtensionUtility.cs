using System.Text;

namespace WinPassProject
{
    public static class ExtensionUtility
    {
        
        public static string GetHexString(this byte[]? data, string separator = " ")
        {
            if (data == null || data.Length == 0)
                return string.Empty;

            StringBuilder sb = new StringBuilder(data.Length * 3);
            for (int i = 0; i < data.Length; i++)
            {
                sb.Append(data[i].ToString("X2"));
                if (i < data.Length - 1)
                    sb.Append(separator);
            }

            return sb.ToString();
        }
        public static void PrintBits(this byte[] bytes)
        {
            if (bytes == null)
            {
                Console.WriteLine("(null)");
                return;
            }

            var sb = new StringBuilder();

            for (int i = 0; i < bytes.Length; i++)
            {
                byte b = bytes[i];
                for (int bit = 7; bit >= 0; bit--)
                {
                    sb.Append(((b >> bit) & 1) != 0 ? '1' : '0');
                }

                // Add spacing for readability
                if (i < bytes.Length - 1)
                    sb.Append(' ');
            }

            Console.WriteLine(sb.ToString());
        }
        public static void PrintHex(this byte[] data, string title = "", string separator = " ")
        { 
            Console.WriteLine(title + data.GetHexString(separator));
        }
        public static void PrintString(this byte[] data) => Console.WriteLine(Encoding.UTF8.GetString(data)); 
    }
}