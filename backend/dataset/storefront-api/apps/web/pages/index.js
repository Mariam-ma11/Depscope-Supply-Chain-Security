import axios from 'axios'

export async function getServerSideProps() {
  const { data } = await axios.get(process.env.API_URL + '/products')
  return { props: { products: data } }
}

export default function Home({ products }) {
  return (
    <main>
      <h1>Storefront</h1>
      <ul>{products.map((p) => <li key={p.id}>{p.name}: {p.price} EGP</li>)}</ul>
    </main>
  )
}
